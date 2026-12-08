#!/usr/bin/env python3
"""File operations performed as the Hestia customer, beneath an open home fd."""

from __future__ import annotations

from contextlib import contextmanager
import ctypes
import errno
import json
import os
import re
import secrets
import stat
import sys
import zipfile


DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
FILE = os.O_NOFOLLOW | os.O_CLOEXEC
MAX_ARCHIVE_BYTES = 4 * 1024 ** 3
MAX_ARCHIVE_OUTPUT_BYTES = MAX_ARCHIVE_BYTES + 64 * 1024 ** 2
MAX_ARCHIVE_ENTRIES = 100000
MAX_ARCHIVE_DEPTH = 128
MAX_DELETE_DEPTH = 128
JOB_ID = re.compile(r'^[a-f0-9]{32}$')
BATCH_ACTIONS = ('fs-batch-copy', 'fs-batch-move', 'fs-batch-delete')
LIST_PAGE_SIZE = 200
MAX_SELECTED_ITEMS = LIST_PAGE_SIZE
SEARCH_PAGE_SIZE = 100
MAX_SEARCH_NODES = 50000
MAX_SEARCH_MATCHES = 10000
MAX_SEARCH_DEPTH = 64
MAX_IMAGE_PREVIEW_BYTES = 16 * 1024 * 1024


class Refused(Exception):
    pass


def components(value, *, root=False):
    if not isinstance(value, str) or len(value.encode('utf-8')) > 4096 or value.startswith('/'):
        raise Refused('Invalid file path.')
    if value == '' and root:
        return []
    parts = value.split('/')
    if any(part in ('', '.', '..') or len(part.encode('utf-8')) > 255 or
           any(ord(char) < 32 or ord(char) == 127 for char in part) for part in parts):
        raise Refused('Invalid file path.')
    return parts


@contextmanager
def directory(home_fd, parts):
    # Reopen the already pinned home inode under the customer's credentials.
    fd = os.open('.', DIRECTORY, dir_fd=home_fd)
    try:
        for part in parts:
            next_fd = os.open(part, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        yield fd
    finally:
        os.close(fd)


@contextmanager
def parent(home_fd, value):
    parts = components(value)
    with directory(home_fd, parts[:-1]) as fd:
        yield fd, parts[-1]


def regular(fd, name):
    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode):
        raise Refused('Expected a regular file.')
    return info


def require_deletable_parent(fd):
    # A recursive delete must not empty a tree before a final rmdir fails
    # because the customer cannot write to its parent (e.g. Hestia's home).
    if not os.access('.', os.W_OK | os.X_OK, dir_fd=fd, effective_ids=True):
        raise Refused('The customer cannot delete items from this folder.')


def require_removable_entry(fd, info):
    parent_info = os.fstat(fd)
    if (parent_info.st_mode & stat.S_ISVTX and
            os.geteuid() not in (0, parent_info.st_uid, info.st_uid)):
        raise Refused('The customer cannot delete an item in this folder.')


def require_deletable_tree(fd, depth=0):
    # Check every nested directory and sticky entry before removing anything.
    # The later delete still uses no-follow directory FDs to contain races.
    if depth >= MAX_DELETE_DEPTH:
        raise Refused('Folder nesting exceeds the recursive deletion limit.')
    require_deletable_parent(fd)
    for name in os.listdir(fd):
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        require_removable_entry(fd, info)
        if stat.S_ISDIR(info.st_mode):
            with directory(fd, [name]) as child:
                require_deletable_tree(child, depth + 1)


def download_range(value, size):
    if value is None:
        return 0, size
    if not isinstance(value, str) or len(value) > 80:
        raise Refused('Invalid download range.')
    match = re.fullmatch(r'bytes=([0-9]*)-([0-9]*)', value)
    if match is None or (not match[1] and not match[2]) or size == 0:
        raise Refused('Invalid download range.')
    if match[1]:
        start = int(match[1])
        end = min(int(match[2]), size - 1) if match[2] else size - 1
        if start >= size or end < start:
            raise Refused('Invalid download range.')
    else:
        suffix = int(match[2])
        if suffix == 0:
            raise Refused('Invalid download range.')
        start = max(0, size - suffix)
        end = size - 1
    return start, end - start + 1


def image_mime(header):
    if header.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'image/png'
    if header.startswith(b'\xff\xd8\xff'):
        return 'image/jpeg'
    if header.startswith((b'GIF87a', b'GIF89a')):
        return 'image/gif'
    if header.startswith(b'RIFF') and header[8:12] == b'WEBP':
        return 'image/webp'
    raise Refused('Image preview is unavailable for this file.')


def rename_new(source_fd, source, target_fd, target):
    # Linux renameat2 prevents a concurrent destination from being overwritten.
    libc = ctypes.CDLL(None, use_errno=True)
    result = libc.renameat2(source_fd, os.fsencode(source), target_fd,
                            os.fsencode(target), 1)  # RENAME_NOREPLACE
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), target)


def remove_tree(fd):
    for name in os.listdir(fd):
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            child = os.open(name, DIRECTORY, dir_fd=fd)
            try:
                remove_tree(child)
            finally:
                os.close(child)
            os.rmdir(name, dir_fd=fd)
        else:
            os.unlink(name, dir_fd=fd)


def copy_regular(source_dir, source_name, target_dir, target_name):
    source = os.open(source_name, os.O_RDONLY | FILE, dir_fd=source_dir)
    target = None
    completed = False
    try:
        info = os.fstat(source)
        if not stat.S_ISREG(info.st_mode):
            raise Refused('Only regular files can be copied.')
        target = os.open(target_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | FILE,
                         mode=0o600, dir_fd=target_dir)
        copied = 0
        while copied < info.st_size:
            block = os.read(source, min(1024 * 1024, info.st_size - copied))
            if not block:
                raise Refused('Copy source changed.')
            copied += len(block)
            while block:
                block = block[os.write(target, block):]
        finished = os.fstat(source)
        if (os.read(source, 1) or
                (finished.st_dev, finished.st_ino, finished.st_size,
                 finished.st_mtime_ns, finished.st_ctime_ns) !=
                (info.st_dev, info.st_ino, info.st_size,
                 info.st_mtime_ns, info.st_ctime_ns)):
            raise Refused('Copy source changed.')
        os.fchmod(target, stat.S_IMODE(info.st_mode) & 0o777)
        os.fsync(target)
        completed = True
    finally:
        os.close(source)
        if target is not None:
            os.close(target)
            if not completed:
                os.unlink(target_name, dir_fd=target_dir)


def copy_tree(source_dir, source_name, target_dir, target_name, modes, parts=(), depth=0):
    if depth > 128:
        raise Refused('Folder nesting exceeds the copy limit.')
    source = os.open(source_name, DIRECTORY, dir_fd=source_dir)
    try:
        source_mode = stat.S_IMODE(os.fstat(source).st_mode) & 0o777
        os.mkdir(target_name, 0o700, dir_fd=target_dir)
        target = os.open(target_name, DIRECTORY, dir_fd=target_dir)
        try:
            for name in sorted(os.listdir(source)):
                components(name)
                info = os.stat(name, dir_fd=source, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    copy_tree(source, name, target, name, modes, parts + (name,), depth + 1)
                elif stat.S_ISREG(info.st_mode):
                    copy_regular(source, name, target, name)
                else:
                    raise Refused('Folder contains an unsupported file type.')
            os.fsync(target)
            modes.append((parts, source_mode))
        finally:
            os.close(target)
    finally:
        os.close(source)


def archive_stage(prefix, job_id):
    if job_id is None:
        return prefix + secrets.token_hex(12)
    if not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id):
        raise Refused('Invalid archive job.')
    return prefix + job_id


def search_files(home_fd, path, query, page):
    if (not isinstance(query, str) or not query.strip() or
            len(query.encode('utf-8')) > 128 or
            any(ord(char) < 32 or ord(char) == 127 for char in query)):
        raise Refused('Invalid file search.')
    if type(page) is not int or page < 0 or page > 1000000:
        raise Refused('Invalid search page.')
    base = components(path, root=True)
    needle = query.casefold()
    matches = []
    scanned = 0

    def walk(fd, parts, depth):
        nonlocal scanned
        with os.scandir(fd) as listing:
            for entry in listing:
                name = entry.name
                scanned += 1
                if scanned > MAX_SEARCH_NODES:
                    raise Refused('Search exceeds 50,000 entries. Choose a smaller folder.')
                try:
                    components(name)
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except (Refused, FileNotFoundError):
                    continue
                if stat.S_ISDIR(info.st_mode):
                    kind = 'directory'
                elif stat.S_ISREG(info.st_mode):
                    kind = 'file'
                else:
                    continue
                child_parts = [*parts, name]
                relative = '/'.join(child_parts)
                if len(relative.encode('utf-8')) > 4096:
                    continue
                if needle in name.casefold():
                    matches.append(dict(path=relative, kind=kind, size=info.st_size,
                                        mode=format(stat.S_IMODE(info.st_mode) & 0o777, '03o'),
                                        modified=int(info.st_mtime)))
                    if len(matches) > MAX_SEARCH_MATCHES:
                        raise Refused('Search has more than 10,000 matches. Refine the query.')
                if kind == 'directory':
                    if depth >= MAX_SEARCH_DEPTH:
                        raise Refused('Search folder nesting is too deep.')
                    try:
                        child = os.open(name, DIRECTORY, dir_fd=fd)
                    except OSError as exc:
                        if exc.errno in (errno.ENOENT, errno.ELOOP, errno.ENOTDIR,
                                         errno.EACCES, errno.EPERM):
                            continue
                        raise
                    try:
                        walk(child, child_parts, depth + 1)
                    except PermissionError:
                        pass
                    finally:
                        os.close(child)

    with directory(home_fd, base) as base_fd:
        walk(base_fd, base, 0)
    matches.sort(key=lambda item: (item['path'].casefold(), item['path']))
    total = len(matches)
    page = min(page, (total - 1) // SEARCH_PAGE_SIZE) if total else 0
    start = page * SEARCH_PAGE_SIZE
    return dict(path=path, query=query, entries=matches[start:start + SEARCH_PAGE_SIZE],
                total=total, page=page, page_size=SEARCH_PAGE_SIZE, scanned=scanned)


def archive_cleanup(home_fd, destination, archive_action, job_id):
    if not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id) or archive_action not in (
            'fs-archive-create', 'fs-archive-extract'):
        raise Refused('Invalid archive cleanup request.')
    parts = components(destination)
    prefix = '.reseller-archive-' if archive_action == 'fs-archive-create' else '.reseller-extract-'
    stage_name = prefix + job_id
    try:
        with directory(home_fd, parts[:-1]) as target_dir:
            try:
                info = os.stat(stage_name, dir_fd=target_dir, follow_symlinks=False)
            except FileNotFoundError:
                return dict(cleaned=False)
            if info.st_uid != os.geteuid() or (archive_action == 'fs-archive-create' and
                                               (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1)) or (
                    archive_action == 'fs-archive-extract' and not stat.S_ISDIR(info.st_mode)):
                raise Refused('Archive staging path changed; manual review required.')
            if archive_action == 'fs-archive-create':
                os.unlink(stage_name, dir_fd=target_dir)
            else:
                with directory(target_dir, [stage_name]) as stage:
                    remove_tree(stage)
                os.rmdir(stage_name, dir_fd=target_dir)
    except FileNotFoundError:
        return dict(cleaned=False)
    return dict(cleaned=True)


def batch_cleanup(home_fd, destination, job_id):
    if not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id):
        raise Refused('Invalid file job cleanup request.')
    folder = components(destination, root=True)
    stage_name = '.reseller-copy-' + job_id
    try:
        with directory(home_fd, folder) as target_dir:
            try:
                info = os.stat(stage_name, dir_fd=target_dir, follow_symlinks=False)
            except FileNotFoundError:
                return dict(cleaned=False)
            if info.st_uid != os.geteuid() or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1):
                raise Refused('File copy staging path changed; manual review required.')
            if stat.S_ISREG(info.st_mode):
                os.unlink(stage_name, dir_fd=target_dir)
            elif stat.S_ISDIR(info.st_mode):
                with directory(target_dir, [stage_name]) as stage:
                    remove_tree(stage)
                os.rmdir(stage_name, dir_fd=target_dir)
            else:
                raise Refused('File copy staging path changed; manual review required.')
    except FileNotFoundError:
        return dict(cleaned=False)
    return dict(cleaned=True)


def batch_check(home_fd, paths, destination, action):
    if action not in BATCH_ACTIONS or not isinstance(paths, list) or not 1 <= len(paths) <= MAX_SELECTED_ITEMS:
        raise Refused(f'Select between 1 and {MAX_SELECTED_ITEMS} files or folders.')
    source_parts = [components(path) for path in paths]
    if len(set(paths)) != len(paths) or any(parts[:-1] != source_parts[0][:-1] for parts in source_parts):
        raise Refused('Choose distinct items from one folder.')
    targets = None
    if action != 'fs-batch-delete':
        targets = components(destination, root=True)
        for parts in source_parts:
            if targets[:len(parts)] == parts:
                raise Refused('Destination folder cannot be inside a selected item.')
    with directory(home_fd, source_parts[0][:-1]) as source_dir:
        if action == 'fs-batch-delete':
            require_deletable_parent(source_dir)
        items = []
        for parts in source_parts:
            info = os.stat(parts[-1], dir_fd=source_dir, follow_symlinks=False)
            kind = ('directory' if stat.S_ISDIR(info.st_mode) else
                    'file' if stat.S_ISREG(info.st_mode) else None)
            if kind is None:
                raise Refused('Only regular files and folders can be selected.')
            items.append(dict(path='/'.join(parts), kind=kind, name=parts[-1]))
        if targets is not None:
            with directory(home_fd, targets) as target_dir:
                for item in items:
                    try:
                        os.stat(item['name'], dir_fd=target_dir, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        raise Refused('A destination item already exists.')
    return items


def batch_operate(request):
    home_fd = request['home_fd']
    action = request['action']
    paths = request.get('paths')
    destination = request.get('destination')
    items = batch_check(home_fd, paths, destination, action)
    if action == 'fs-batch-delete' and request.get('confirm') != 'DELETE SELECTED':
        raise Refused('Batch deletion confirmation does not match.')
    job_id = request.get('job_id')
    if not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id):
        raise Refused('Invalid file job.')
    done = 0
    try:
        for item in items:
            if action == 'fs-batch-delete':
                operate(dict(home_fd=home_fd,
                             action='fs-delete-tree' if item['kind'] == 'directory' else 'fs-delete',
                             path=item['path'], confirm=item['path'], expected_kind=item['kind']))
            else:
                target = (destination + '/' if destination else '') + item['name']
                operate(dict(home_fd=home_fd,
                             action='fs-copy' if action == 'fs-batch-copy' else 'fs-move',
                             path=item['path'], destination=target, job_id=job_id))
            done += 1
    except (Refused, OSError) as exc:
        raise Refused(f'Batch stopped after {done} of {len(items)} items. Check files before retrying.') from exc
    return dict(completed=done, total=len(items))


def archive_create(home_fd, path, destination, job_id=None, paths=None):
    if paths is None:
        paths = [path]
    if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_SELECTED_ITEMS:
        raise Refused(f'Select between 1 and {MAX_SELECTED_ITEMS} files or folders.')
    source_parts = [components(source) for source in paths]
    if len(set(paths)) != len(paths) or any(parts[:-1] != source_parts[0][:-1] for parts in source_parts):
        raise Refused('Choose distinct items from one folder.')
    destination_parts = components(destination)
    for parts in source_parts:
        if destination_parts[:len(parts)] == parts:
            raise Refused('Archive destination cannot be inside a selected item.')
    with directory(home_fd, source_parts[0][:-1]) as source_dir:
        for parts in source_parts:
            info = os.stat(parts[-1], dir_fd=source_dir, follow_symlinks=False)
            if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                raise Refused('Only regular files and folders can be archived.')
        with directory(home_fd, destination_parts[:-1]) as target_dir:
            try:
                os.stat(destination_parts[-1], dir_fd=target_dir, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise Refused('Archive destination already exists.')
            temp = archive_stage('.reseller-archive-', job_id)
            output = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | FILE,
                             mode=0o600, dir_fd=target_dir)
            try:
                counters = {'entries': 0, 'bytes': 0}

                def add_item(source_parent, name, archive_name, archive, depth=0):
                    components(name)
                    components(archive_name)
                    if depth > MAX_ARCHIVE_DEPTH:
                        raise Refused('Archive folder nesting is too deep.')
                    counters['entries'] += 1
                    if counters['entries'] > MAX_ARCHIVE_ENTRIES:
                        raise Refused('Archive has too many entries.')
                    item = os.stat(name, dir_fd=source_parent, follow_symlinks=False)
                    if stat.S_ISDIR(item.st_mode):
                        archive.writestr(archive_name + '/', b'')
                        child = os.open(name, DIRECTORY, dir_fd=source_parent)
                        try:
                            for subname in sorted(os.listdir(child)):
                                add_item(child, subname, archive_name + '/' + subname, archive, depth + 1)
                        finally:
                            os.close(child)
                    elif stat.S_ISREG(item.st_mode):
                        opened = os.open(name, os.O_RDONLY | FILE, dir_fd=source_parent)
                        try:
                            actual = os.fstat(opened)
                            if (not stat.S_ISREG(actual.st_mode) or
                                    (actual.st_dev, actual.st_ino) != (item.st_dev, item.st_ino)):
                                raise Refused('Archive contains an unsupported file.')
                            counters['bytes'] += actual.st_size
                            if counters['bytes'] > MAX_ARCHIVE_BYTES:
                                raise Refused('Archive source exceeds 4 GiB.')
                            with os.fdopen(os.dup(opened), 'rb') as source, archive.open(archive_name, 'w', force_zip64=True) as stored:
                                while True:
                                    block = source.read(1024 * 1024)
                                    if not block:
                                        break
                                    if source.tell() > actual.st_size or counters['bytes'] - actual.st_size + source.tell() > MAX_ARCHIVE_BYTES:
                                        raise Refused('Archive source changed or exceeds 4 GiB.')
                                    stored.write(block)
                                    if os.fstat(output).st_size > MAX_ARCHIVE_OUTPUT_BYTES:
                                        raise Refused('ZIP output exceeds the size limit.')
                                if source.tell() != actual.st_size:
                                    raise Refused('Archive source changed during compression.')
                            finished = os.fstat(opened)
                            if ((finished.st_size, finished.st_mtime_ns,
                                 finished.st_ctime_ns) !=
                                    (actual.st_size, actual.st_mtime_ns,
                                     actual.st_ctime_ns)):
                                raise Refused('Archive source changed during compression.')
                        finally:
                            os.close(opened)
                    else:
                        raise Refused('Archive contains an unsupported file.')

                with os.fdopen(os.dup(output), 'wb') as stream:
                    with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED,
                                         compresslevel=6, allowZip64=True) as archive:
                        for parts in source_parts:
                            add_item(source_dir, parts[-1], parts[-1], archive)
                if os.fstat(output).st_size > MAX_ARCHIVE_OUTPUT_BYTES:
                    raise Refused('ZIP output exceeds the size limit.')
                os.fsync(output)
                os.link(temp, destination_parts[-1], src_dir_fd=target_dir,
                        dst_dir_fd=target_dir, follow_symlinks=False)
            finally:
                os.close(output)
                os.unlink(temp, dir_fd=target_dir)
    return dict(path=path, destination=destination)


def archive_extract(home_fd, path, destination, job_id=None):
    destination_parts = components(destination)
    with parent(home_fd, path) as (source_dir, source_name):
        regular(source_dir, source_name)
        source = os.open(source_name, os.O_RDONLY | FILE, dir_fd=source_dir)
        try:
            if os.fstat(source).st_size > MAX_ARCHIVE_OUTPUT_BYTES:
                raise Refused('ZIP file exceeds the size limit.')
            with os.fdopen(os.dup(source), 'rb') as stream:
                with zipfile.ZipFile(stream) as archive:
                    entries = archive.infolist()
                    if len(entries) > MAX_ARCHIVE_ENTRIES:
                        raise Refused('Archive has too many entries.')
                    names = set()
                    total = 0
                    for entry in entries:
                        raw = entry.filename.rstrip('/') if entry.is_dir() else entry.filename
                        parts = components(raw)
                        if len(parts) > MAX_ARCHIVE_DEPTH + 1:
                            raise Refused('Archive folder nesting is too deep.')
                        if raw in names or entry.flag_bits & 0x1:
                            raise Refused('Archive contains duplicate or encrypted entries.')
                        names.add(raw)
                        mode = (entry.external_attr >> 16) & 0o170000
                        if mode not in (0, stat.S_IFREG if not entry.is_dir() else stat.S_IFDIR):
                            raise Refused('Archive contains an unsupported file type.')
                        if not entry.is_dir():
                            total += entry.file_size
                            if total > MAX_ARCHIVE_BYTES:
                                raise Refused('Archive expands beyond 4 GiB.')
                    with directory(home_fd, destination_parts[:-1]) as target_dir:
                        try:
                            os.stat(destination_parts[-1], dir_fd=target_dir, follow_symlinks=False)
                        except FileNotFoundError:
                            pass
                        else:
                            raise Refused('Archive destination already exists.')
                        temporary = archive_stage('.reseller-extract-', job_id)
                        os.mkdir(temporary, 0o700, dir_fd=target_dir)
                        stage = os.open(temporary, DIRECTORY, dir_fd=target_dir)
                        completed = False
                        try:
                            for entry in entries:
                                raw = entry.filename.rstrip('/') if entry.is_dir() else entry.filename
                                parts = components(raw)
                                parent_fd = os.open('.', DIRECTORY, dir_fd=stage)
                                try:
                                    for component in parts[:-1]:
                                        try:
                                            os.mkdir(component, 0o755, dir_fd=parent_fd)
                                        except FileExistsError:
                                            pass
                                        next_fd = os.open(component, DIRECTORY, dir_fd=parent_fd)
                                        os.close(parent_fd)
                                        parent_fd = next_fd
                                    if entry.is_dir():
                                        try:
                                            os.mkdir(parts[-1], 0o755, dir_fd=parent_fd)
                                        except FileExistsError:
                                            pass
                                    else:
                                        output = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | FILE,
                                                         mode=0o644, dir_fd=parent_fd)
                                        try:
                                            remaining = entry.file_size
                                            with archive.open(entry) as item:
                                                while remaining:
                                                    block = item.read(min(1024 * 1024, remaining))
                                                    if not block:
                                                        raise Refused('Archive entry is truncated.')
                                                    remaining -= len(block)
                                                    while block:
                                                        block = block[os.write(output, block):]
                                            os.fsync(output)
                                        finally:
                                            os.close(output)
                                finally:
                                    os.close(parent_fd)
                            rename_new(target_dir, temporary, target_dir, destination_parts[-1])
                            completed = True
                        finally:
                            if not completed:
                                remove_tree(stage)
                            os.close(stage)
                            if not completed:
                                os.rmdir(temporary, dir_fd=target_dir)
        finally:
            os.close(source)
    return dict(path=path, destination=destination)


def operate(request):
    home_fd = request['home_fd']
    action = request['action']
    path = request.get('path')
    if action == 'fs-search':
        return search_files(home_fd, path, request.get('query'), request.get('page', 0))
    if action == 'fs-list':
        page = request.get('page', 0)
        if type(page) is not int or page < 0 or page > 1000000:
            raise Refused('Invalid file page.')
        with directory(home_fd, components(path, root=True)) as fd:
            entries = []
            names = os.listdir(fd)
            if len(names) > 100000:
                raise Refused('Folder contains more than 100000 entries.')
            total = len(names)
            page = min(page, (total - 1) // LIST_PAGE_SIZE) if total else 0
            start = page * LIST_PAGE_SIZE
            for name in sorted(names)[start:start + LIST_PAGE_SIZE]:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                kind = ('directory' if stat.S_ISDIR(info.st_mode) else
                        'file' if stat.S_ISREG(info.st_mode) else
                        'link' if stat.S_ISLNK(info.st_mode) else 'other')
                entries.append(dict(name=name, kind=kind, size=info.st_size,
                                    mode=format(stat.S_IMODE(info.st_mode) & 0o777, '03o'),
                                    modified=int(info.st_mtime)))
            return dict(path=path, entries=entries, page=page, total=total,
                        page_size=LIST_PAGE_SIZE)
    if action == 'fs-chmod':
        value = request.get('mode')
        if not isinstance(value, str) or not re.fullmatch(r'[0-7]{3}', value):
            raise Refused('Permissions must be three octal digits.')
        mode = int(value, 8)
        with parent(home_fd, path) as (fd, name):
            opened = os.open(name, os.O_PATH | FILE, dir_fd=fd)
            try:
                info = os.fstat(opened)
                if (not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode))
                        or info.st_uid != os.geteuid()
                        or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)):
                    raise Refused('Only customer-owned files and folders can change permissions.')
                # The procfs magic link refers to this pinned inode, even if its name changes.
                os.chmod(f'/proc/self/fd/{opened}', mode)
                if (stat.S_IMODE(os.fstat(opened).st_mode) & 0o777) != mode:
                    raise Refused('File permissions did not change.')
            finally:
                os.close(opened)
        return dict(path=path, mode=value)
    if action == 'fs-read':
        with parent(home_fd, path) as (fd, name):
            info = regular(fd, name)
            if info.st_size > 32 * 1024:
                raise Refused('File exceeds the editor size limit.')
            opened = os.open(name, os.O_RDONLY | FILE, dir_fd=fd)
            try:
                data = os.read(opened, 32 * 1024 + 1)
            finally:
                os.close(opened)
            if len(data) > 32 * 1024:
                raise Refused('File exceeds the editor size limit.')
            try:
                content = data.decode('utf-8')
            except UnicodeDecodeError as exc:
                raise Refused('File is not UTF-8 text.') from exc
            return dict(path=path, content=content)
    if action in ('fs-write', 'fs-create'):
        content = request.get('content')
        if not isinstance(content, str) or len(content.encode('utf-8')) > 32 * 1024:
            raise Refused('Editor content exceeds 32 KiB.')
        with parent(home_fd, path) as (fd, name):
            mode = 0o644
            if action == 'fs-write':
                try:
                    mode = stat.S_IMODE(regular(fd, name).st_mode)
                except FileNotFoundError:
                    pass
            temp_name = '.reseller-tmp-' + secrets.token_hex(12)
            opened = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | FILE,
                             mode=0o600, dir_fd=fd)
            try:
                os.fchmod(opened, mode & 0o777)
                data = content.encode('utf-8')
                while data:
                    data = data[os.write(opened, data):]
                os.fsync(opened)
                if action == 'fs-create':
                    try:
                        rename_new(fd, temp_name, fd, name)
                    except FileExistsError as exc:
                        raise Refused('File already exists.') from exc
                else:
                    os.replace(temp_name, name, src_dir_fd=fd, dst_dir_fd=fd)
            finally:
                os.close(opened)
                try:
                    os.unlink(temp_name, dir_fd=fd)
                except FileNotFoundError:
                    pass
        return dict(path=path)
    if action == 'fs-mkdir':
        with parent(home_fd, path) as (fd, name):
            os.mkdir(name, 0o755, dir_fd=fd)
        return dict(path=path)
    if action == 'fs-upload':
        source = request['upload_fd']
        if type(source) is not int or source < 0:
            raise Refused('Invalid uploaded file handle.')
        with parent(home_fd, path) as (fd, name):
            opened = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | FILE,
                             mode=0o644, dir_fd=fd)
            completed = False
            try:
                expected = os.fstat(source).st_size
                total = 0
                while True:
                    block = os.read(source, 1024 * 1024)
                    if not block:
                        break
                    total += len(block)
                    if total > expected:
                        raise Refused('Upload source changed.')
                    while block:
                        block = block[os.write(opened, block):]
                if total != expected:
                    raise Refused('Upload source changed.')
                os.fsync(opened)
                completed = True
            finally:
                os.close(opened)
                if not completed:
                    os.unlink(name, dir_fd=fd)
        return dict(path=path)
    if action == 'fs-archive-create':
        return archive_create(home_fd, path, request.get('destination'), request.get('job_id'),
                              request.get('paths'))
    if action == 'fs-archive-extract':
        return archive_extract(home_fd, path, request.get('destination'), request.get('job_id'))
    if action == 'fs-archive-cleanup':
        return archive_cleanup(home_fd, request.get('destination'),
                               request.get('archive_action'), request.get('job_id'))
    if action == 'fs-batch-preflight':
        return dict(items=batch_check(home_fd, request.get('paths'), request.get('destination'),
                                      request.get('batch_action')))
    if action == 'fs-batch-cleanup':
        return batch_cleanup(home_fd, request.get('destination'), request.get('job_id'))
    if action in BATCH_ACTIONS:
        return batch_operate(request)
    if action in ('fs-move', 'fs-copy'):
        destination = request.get('destination')
        source_parts = components(path)
        destination_parts = components(destination)
        if source_parts == destination_parts:
            raise Refused('Choose a different destination.')
        if destination_parts[:len(source_parts)] == source_parts:
            raise Refused('Destination cannot be inside the source.')
        with directory(home_fd, source_parts[:-1]) as source_dir:
            with directory(home_fd, destination_parts[:-1]) as target_dir:
                source_name, target_name = source_parts[-1], destination_parts[-1]
                info = os.stat(source_name, dir_fd=source_dir, follow_symlinks=False)
                if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                    raise Refused('Unsupported file type.')
                try:
                    os.stat(target_name, dir_fd=target_dir, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise Refused('Destination already exists.')
                if action == 'fs-move':
                    rename_new(source_dir, source_name, target_dir, target_name)
                else:
                    job_id = request.get('job_id')
                    if job_id is not None and (not isinstance(job_id, str) or not JOB_ID.fullmatch(job_id)):
                        raise Refused('Invalid file job.')
                    temporary = ('.reseller-copy-' + job_id if job_id is not None else
                                 '.reseller-copy-' + secrets.token_hex(12))
                    if stat.S_ISREG(info.st_mode):
                        if job_id is None:
                            copy_regular(source_dir, source_name, target_dir, target_name)
                        else:
                            try:
                                copy_regular(source_dir, source_name, target_dir, temporary)
                                rename_new(target_dir, temporary, target_dir, target_name)
                            finally:
                                try:
                                    os.unlink(temporary, dir_fd=target_dir)
                                except FileNotFoundError:
                                    pass
                    else:
                        modes = []
                        try:
                            copy_tree(source_dir, source_name, target_dir, temporary, modes)
                            rename_new(target_dir, temporary, target_dir, target_name)
                        except Exception:
                            try:
                                with directory(target_dir, [temporary]) as staged:
                                    remove_tree(staged)
                                os.rmdir(temporary, dir_fd=target_dir)
                            except FileNotFoundError:
                                pass
                            raise
                        for parts, mode in modes:
                            with directory(target_dir, [target_name, *parts]) as copied:
                                os.fchmod(copied, mode)
        return dict(path=path, destination=destination)
    if action in ('fs-delete', 'fs-delete-tree'):
        if request.get('confirm') != path:
            raise Refused('Deletion confirmation does not match.')
        with parent(home_fd, path) as (fd, name):
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            expected_kind = request.get('expected_kind')
            if expected_kind is not None and (expected_kind not in ('file', 'directory') or
                                              (stat.S_ISDIR(info.st_mode) != (expected_kind == 'directory')) or
                                              (expected_kind == 'file' and not stat.S_ISREG(info.st_mode))):
                raise Refused('Selected file type changed.')
            require_deletable_parent(fd)
            require_removable_entry(fd, info)
            if stat.S_ISDIR(info.st_mode):
                if action == 'fs-delete-tree':
                    with directory(fd, [name]) as target:
                        require_deletable_tree(target)
                        remove_tree(target)
                os.rmdir(name, dir_fd=fd)
            elif stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
                if action == 'fs-delete-tree':
                    raise Refused('Choose a folder for recursive deletion.')
                os.unlink(name, dir_fd=fd)
            else:
                raise Refused('Unsupported file type.')
        return dict(path=path)
    raise Refused('Unknown file operation.')


def download(request):
    if not isinstance(request, dict) or request.get('action') != 'fs-download':
        raise Refused('Invalid download request.')
    home_fd = request['home_fd']
    path = request.get('path')
    preview = request.get('preview', False)
    if type(preview) is not bool:
        raise Refused('Invalid preview request.')
    with parent(home_fd, path) as (fd, name):
        regular(fd, name)
        opened = os.open(name, os.O_RDONLY | FILE, dir_fd=fd)
        try:
            info = os.fstat(opened)
            if not stat.S_ISREG(info.st_mode):
                raise Refused('File is unavailable.')
            mime = None
            if preview:
                if info.st_size > MAX_IMAGE_PREVIEW_BYTES:
                    raise Refused('Image preview exceeds 16 MiB.')
                mime = image_mime(os.pread(opened, 16, 0))
            offset, length = download_range(request.get('range'), info.st_size)
            sys.stdout.buffer.write(json.dumps(dict(ok=True, size=length, offset=offset,
                                                    total_size=info.st_size,
                                                    mime=mime)).encode('utf-8') + b'\n')
            sys.stdout.buffer.flush()
            os.lseek(opened, offset, os.SEEK_SET)
            remaining = length
            while remaining:
                block = os.read(opened, min(1024 * 1024, remaining))
                if not block:
                    raise Refused('File changed during download.')
                sys.stdout.buffer.write(block)
                remaining -= len(block)
            sys.stdout.buffer.flush()
        finally:
            os.close(opened)


def selected_zip(home_fd, paths, output, ready=None):
    items = batch_check(home_fd, paths, '', 'fs-batch-delete')
    counters = {'entries': 0, 'bytes': 0}

    class LimitedOutput:
        def __init__(self, stream):
            self.stream = stream
            self.size = 0
            self.aborted = False

        def write(self, data):
            if self.aborted:
                raise BrokenPipeError('ZIP stream aborted before completion.')
            self.size += len(data)
            if self.size > MAX_ARCHIVE_OUTPUT_BYTES:
                raise Refused('ZIP output exceeds the size limit.')
            return self.stream.write(data)

        def flush(self):
            self.stream.flush()

    def visit(parent_fd, name, archive_name, archive=None, depth=0):
        components(name)
        components(archive_name)
        if depth > MAX_ARCHIVE_DEPTH:
            raise Refused('Archive folder nesting is too deep.')
        counters['entries'] += 1
        if counters['entries'] > MAX_ARCHIVE_ENTRIES:
            raise Refused('Archive has too many entries.')
        info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            if archive is not None:
                archive.writestr(archive_name + '/', b'')
            child = os.open(name, DIRECTORY, dir_fd=parent_fd)
            try:
                for subname in sorted(os.listdir(child)):
                    visit(child, subname, archive_name + '/' + subname, archive, depth + 1)
            finally:
                os.close(child)
        elif stat.S_ISREG(info.st_mode):
            counters['bytes'] += info.st_size
            if counters['bytes'] > MAX_ARCHIVE_BYTES:
                raise Refused('Archive source exceeds 4 GiB.')
            if archive is not None:
                opened = os.open(name, os.O_RDONLY | FILE, dir_fd=parent_fd)
                try:
                    actual = os.fstat(opened)
                    if (not stat.S_ISREG(actual.st_mode) or actual.st_size != info.st_size or
                            (actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino)):
                        raise Refused('Archive source changed during download.')
                    with archive.open(archive_name, 'w', force_zip64=True) as stored:
                        remaining = actual.st_size
                        while remaining:
                            block = os.read(opened, min(1024 * 1024, remaining))
                            if not block:
                                raise Refused('Archive source changed during download.')
                            stored.write(block)
                            remaining -= len(block)
                        if os.read(opened, 1):
                            raise Refused('Archive source changed during download.')
                        finished = os.fstat(opened)
                        if ((finished.st_size, finished.st_mtime_ns, finished.st_ctime_ns) !=
                                (actual.st_size, actual.st_mtime_ns, actual.st_ctime_ns)):
                            raise Refused('Archive source changed during download.')
                finally:
                    os.close(opened)
        else:
            raise Refused('Archive contains an unsupported file.')

    source_parts = [components(item['path']) for item in items]
    with directory(home_fd, source_parts[0][:-1]) as source_dir:
        for parts in source_parts:
            visit(source_dir, parts[-1], parts[-1])
        counters['entries'] = counters['bytes'] = 0
        if ready is not None:
            ready()
        limited = LimitedOutput(output)
        with zipfile.ZipFile(limited, 'w', compression=zipfile.ZIP_DEFLATED,
                             compresslevel=6, allowZip64=True) as archive:
            try:
                for parts in source_parts:
                    visit(source_dir, parts[-1], parts[-1], archive)
            except BaseException:
                # Once the HTTP body starts, status cannot change. Do not write a
                # central directory for a partial archive that would unzip as valid.
                limited.aborted = True
                raise


def selected_download(request):
    if not isinstance(request, dict) or request.get('action') != 'fs-download-selected':
        raise Refused('Invalid selected download request.')
    paths = request.get('paths')
    if not isinstance(paths, list) or len(json.dumps(paths).encode('utf-8')) > 48000:
        raise Refused('Selected file paths are too long.')
    started = False
    def ready():
        nonlocal started
        sys.stdout.buffer.write(b'{"ok":true,"stream":true}\n')
        sys.stdout.buffer.flush()
        started = True
    try:
        selected_zip(request['home_fd'], paths, sys.stdout.buffer, ready=ready)
        sys.stdout.buffer.flush()
        return 0
    except (Refused, OSError, RuntimeError, zipfile.LargeZipFile, BrokenPipeError):
        if started:
            return 1
        raise


def main():
    try:
        request = json.loads(sys.stdin.buffer.read(65537))
        if not isinstance(request, dict) or len(json.dumps(request)) > 65536:
            raise Refused('Invalid file request.')
        if sys.argv[1:] == ['--download']:
            download(request)
            return 0
        if sys.argv[1:] == ['--download-selected']:
            return selected_download(request)
        if len(sys.argv) == 3 and sys.argv[1] == '--job' and JOB_ID.fullmatch(sys.argv[2]):
            if request.get('job_id') != sys.argv[2] or request.get('action') not in (
                    'fs-archive-create', 'fs-archive-extract', 'fs-archive-cleanup',
                    'fs-batch-copy', 'fs-batch-move', 'fs-batch-delete', 'fs-batch-cleanup'):
                raise Refused('Invalid archive worker request.')
        elif sys.argv[1:] or request.get('action') in (
                'fs-archive-cleanup', 'fs-batch-cleanup', *BATCH_ACTIONS):
            raise Refused('Unsupported file mode.')
        print(json.dumps(dict(ok=True, **operate(request)), ensure_ascii=False))
        return 0
    except (Refused, KeyError, ValueError, OSError, zipfile.BadZipFile,
            zipfile.LargeZipFile, RuntimeError, NotImplementedError) as exc:
        message = str(exc) if isinstance(exc, Refused) else 'File operation is unavailable.'
        print(json.dumps(dict(ok=False, error=message)))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
