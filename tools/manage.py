#!/usr/bin/env python3
"""Install or remove only files owned by Reseller for Hestia."""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import pwd
import re
import secrets
import shutil
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile

if os.name == 'posix':
    import fcntl


ID = 'reseller-for-hestia'
SOURCE = Path(__file__).resolve().parents[1]
HESTIA = Path('/usr/local/hestia')
RELEASES = Path('/opt/reseller-for-hestia.releases')
ACTIVE = Path('/opt/reseller-for-hestia')
ROUTE = HESTIA / 'web/plugins/reseller'
MENU = HESTIA / 'web/js/custom_scripts/reseller-for-hestia.js'
COMMAND = HESTIA / 'bin/v-reseller-hestia'
SUDOERS = Path('/etc/sudoers.d/reseller-for-hestia')
STATE = Path('/var/lib/reseller-for-hestia')
FILEGATOR_TMP = Path('/var/cache/reseller-for-hestia-fm')
FILEGATOR_REQUEST_LOCK = '.requests.lock'
FILEGATOR_REQUEST_LOCK_TEXT = '# Managed by reseller-for-hestia\n'
MARKER = '.addon-owner'
RELEASE_MANIFEST = '.addon-manifest.json'
RELEASE_MARKER_TEXT = ID + '\nmanifest-v1\n'
LOCK_NAME = '.operation-lock'
ASSETS = ('database-exports.js', 'terminal.js', 'native-tables.js')
RETIRED_ASSETS = ('upload.js', 'archive-jobs.js')


def owned_dir(path):
    marker = path / MARKER
    return (not path.is_symlink() and path.is_dir() and not marker.is_symlink()
            and marker.is_file() and marker.read_text(encoding='utf-8')
            in (ID + '\n', RELEASE_MARKER_TEXT))


def verified_bytecode_cache(cache):
    if cache.is_symlink() or not cache.is_dir():
        raise RuntimeError(f'Refusing unexpected addon release entry: {cache}')
    sources = [path for path in cache.parent.glob('*.py')
               if path.is_file() and not path.is_symlink()]
    with tempfile.TemporaryDirectory(prefix='reseller-bytecode-') as temporary:
        expected = Path(temporary) / 'expected.pyc'
        for item in cache.iterdir():
            if item.is_symlink() or not item.is_file() or item.stat().st_nlink != 1:
                raise RuntimeError(f'Refusing unexpected addon release entry: {item}')
            matching = [(source, optimize) for source in sources for optimize in (0, 1, 2)
                        if Path(importlib.util.cache_from_source(
                            str(source), optimization='' if optimize == 0 else str(optimize))).name == item.name]
            if len(matching) != 1:
                raise RuntimeError(f'Refusing unexpected addon release entry: {item}')
            source, optimize = matching[0]
            actual = item.read_bytes()
            # An import through ACTIVE records that symlink path in co_filename.
            # Older releases can retain that bytecode after ACTIVE moves onward.
            alias = ACTIVE / source.relative_to(cache.parent.parent)
            valid = False
            for filename in (str(source), str(alias)):
                for mode in py_compile.PycInvalidationMode:
                    py_compile.compile(str(source), cfile=str(expected), dfile=filename,
                                       doraise=True, optimize=optimize, invalidation_mode=mode)
                    if actual == expected.read_bytes():
                        valid = True
                        break
                if valid:
                    break
            if not valid:
                raise RuntimeError(f'Refusing changed addon release: {item}')


def release_inventory(release, *, accept_bytecode=False):
    directories = []
    files = {}
    for root, dirs, names in os.walk(release, followlinks=False):
        parent = Path(root)
        for name in list(dirs):
            path = parent / name
            if (accept_bytecode and name == '__pycache__' and
                    parent.parent == release and parent.name in ('src', 'tools')):
                verified_bytecode_cache(path)
                dirs.remove(name)
                continue
            if path.is_symlink() or not path.is_dir():
                raise RuntimeError(f'Refusing unexpected addon release entry: {path}')
            directories.append(path.relative_to(release).as_posix())
        for name in names:
            path = parent / name
            if path.name == RELEASE_MANIFEST and parent == release:
                continue
            if path.is_symlink() or not path.is_file():
                raise RuntimeError(f'Refusing unexpected addon release entry: {path}')
            files[path.relative_to(release).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return {'directories': sorted(directories), 'files': dict(sorted(files.items()))}


def check_release(release):
    marker = (release / MARKER).read_text(encoding='utf-8')
    if marker != RELEASE_MARKER_TEXT:
        return  # Releases installed before manifest-v1 remain upgradeable.
    manifest = release / RELEASE_MANIFEST
    if manifest.is_symlink() or not manifest.is_file():
        raise RuntimeError(f'Refusing addon release without manifest: {release}')
    try:
        expected = json.loads(manifest.read_text(encoding='utf-8'))
    except (ValueError, UnicodeError) as exc:
        raise RuntimeError(f'Refusing invalid addon release manifest: {release}') from exc
    if expected != release_inventory(release, accept_bytecode=True):
        raise RuntimeError(f'Refusing changed addon release: {release}')


def check_file(path, prefix, expected=None):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise RuntimeError(f'Refusing unmanaged file: {path}')
    if not path.exists():
        return
    content = path.read_text(encoding='utf-8')
    accepted = expected if isinstance(expected, tuple) else (expected,)
    if not content.startswith(prefix) or (expected is not None and content not in accepted):
        raise RuntimeError(f'Refusing unmanaged file: {path}')


def check_file_manager_routes():
    root = ROUTE / 'fm'
    if not root.exists() and not root.is_symlink():
        return
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise RuntimeError(f'Refusing unexpected file manager route: {root}')
    for customer in root.iterdir():
        info = customer.lstat()
        if (not re.fullmatch(r'[A-Za-z](?:[A-Za-z0-9_-]{0,28}[A-Za-z0-9])?', customer.name)
                or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022):
            raise RuntimeError(f'Refusing unexpected file manager route: {customer}')
        entry = customer / 'index.php'
        if (set(customer.iterdir()) != {entry} or not entry.is_symlink() or
                os.readlink(entry) != '../../index.php'):
            raise RuntimeError(f'Refusing unexpected file manager route: {customer}')


def check_file_manager_tmp():
    root = FILEGATOR_TMP
    if not root.exists() and not root.is_symlink():
        return
    if not owned_dir(root):
        raise RuntimeError(f'Refusing unmanaged file manager storage: {root}')
    info = root.lstat()
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o711:
        raise RuntimeError(f'Refusing changed file manager storage: {root}')
    web_uid = None
    for path in root.iterdir():
        if path.name == MARKER:
            continue
        if path.name == FILEGATOR_REQUEST_LOCK:
            check_file_manager_request_lock(path)
            continue
        if web_uid is None:
            web_uid = pwd.getpwnam('hestiaweb').pw_uid
        info = path.lstat()
        if (not re.fullmatch(r'[a-f0-9]{64}', path.name) or
                not stat.S_ISDIR(info.st_mode) or info.st_uid != web_uid or
                stat.S_IMODE(info.st_mode) != 0o700):
            raise RuntimeError(f'Refusing unexpected file manager storage: {path}')
        for item in path.iterdir():
            info = item.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != web_uid or
                    info.st_nlink != 1):
                raise RuntimeError(f'Refusing unexpected file manager storage: {item}')


def check_file_manager_request_lock(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or (os.name == 'posix' and info.st_uid != 0) or
            (os.name == 'posix' and
             info.st_gid != pwd.getpwnam('hestiaweb').pw_gid) or
            info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o640 or
            path.read_text(encoding='ascii') != FILEGATOR_REQUEST_LOCK_TEXT):
        raise RuntimeError(f'Refusing changed File Manager request lock: {path}')


def ensure_file_manager_request_lock():
    path = FILEGATOR_TMP / FILEGATOR_REQUEST_LOCK
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     getattr(os, 'O_NOFOLLOW', 0), 0o600)
    except FileExistsError:
        check_file_manager_request_lock(path)
        return
    try:
        os.write(fd, FILEGATOR_REQUEST_LOCK_TEXT.encode('ascii'))
        if os.name == 'posix':
            os.fchown(fd, 0, pwd.getpwnam('hestiaweb').pw_gid)
        os.fchmod(fd, 0o640)
        os.fsync(fd)
    finally:
        os.close(fd)


@contextmanager
def file_manager_request_gate():
    if os.name != 'posix':
        yield
        return
    path = FILEGATOR_TMP / FILEGATOR_REQUEST_LOCK
    if not path.exists() and not path.is_symlink():
        # Older addon releases did not have this gate.
        yield
        return
    check_file_manager_request_lock(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError('File Manager request is still running.') from exc
        yield
    finally:
        os.close(fd)


def check_targets():
    release = None
    if ACTIVE.exists() or ACTIVE.is_symlink():
        if not ACTIVE.is_symlink():
            raise RuntimeError(f'Refusing unmanaged code path: {ACTIVE}')
        target = ACTIVE.resolve()
        if target.parent != RELEASES or not owned_dir(target):
            raise RuntimeError(f'Refusing unmanaged code pointer: {ACTIVE}')
        release = target
    for path in (RELEASES, ROUTE, STATE):
        if path.exists() and not owned_dir(path):
            raise RuntimeError(f'Refusing unmanaged directory: {path}')
    check_file_manager_tmp()
    if RELEASES.exists():
        for candidate in RELEASES.iterdir():
            if candidate.name != MARKER and not owned_dir(candidate):
                raise RuntimeError(f'Refusing unmanaged addon release: {candidate}')
            if candidate.name != MARKER:
                check_release(candidate)
    check_file(MENU, '// Managed by ' + ID + '\n',
               (release / 'panel/menu.js').read_text(encoding='utf-8') if release else None)
    check_file(COMMAND, '#!/bin/sh\n# Managed by ' + ID + '\n',
               command_text() if release else None)
    check_file(SUDOERS, '# Managed by ' + ID + '\n',
               sudo_text() if release else None)
    if ROUTE.exists():
        check_file(ROUTE / 'index.php', '<?php\n// Managed by ' + ID + '\n',
                   route_text(release) if release else None)
        for name in ASSETS:
            path = ROUTE / name
            expected = ('// Managed by ' + ID + '\n' +
                        (release / 'panel' / name).read_text(encoding='utf-8')
                        if release and path.exists() else None)
            check_file(path, '// Managed by ' + ID + '\n', expected)
        for name in RETIRED_ASSETS:
            path = ROUTE / name
            if path.exists() or path.is_symlink():
                previous = release / 'panel' / name if release else None
                if previous is None or not previous.is_file() or previous.is_symlink():
                    raise RuntimeError(f'Refusing unexpected retired asset: {path}')
                check_file(path, '// Managed by ' + ID + '\n',
                           '// Managed by ' + ID + '\n' + previous.read_text(encoding='utf-8'))
        check_file_manager_routes()
        unexpected = {item.name for item in ROUTE.iterdir()} - {
            MARKER, 'index.php', 'fm', *ASSETS, *RETIRED_ASSETS}
        if unexpected:
            raise RuntimeError(f'Refusing unexpected file in addon route: {ROUTE}')


def check_installation():
    """Verify a complete installation without importing code from its release."""
    check_targets()
    if not ACTIVE.is_symlink():
        raise RuntimeError('Reseller for Hestia is not installed.')
    for path in (RELEASES, ROUTE, STATE, FILEGATOR_TMP):
        if not owned_dir(path):
            raise RuntimeError(f'Missing addon directory: {path}')
    check_file_manager_request_lock(FILEGATOR_TMP / FILEGATOR_REQUEST_LOCK)
    for path in (MENU, COMMAND, SUDOERS, ROUTE / 'index.php',
                 *(ROUTE / name for name in ASSETS)):
        if not path.is_file():
            raise RuntimeError(f'Missing addon file: {path}')
    print('Reseller for Hestia installation verified.')


def check_source():
    """Refuse source links that copytree/copy2 would otherwise follow."""
    tools = SOURCE / 'tools'
    if tools.is_symlink() or not tools.is_dir():
        raise RuntimeError(f'Missing or linked addon source directory: {tools}')
    for name in ('addon.json', 'LICENSE', 'README.md', 'tools/manage.py'):
        path = SOURCE / name
        if path.is_symlink() or not path.is_file():
            raise RuntimeError(f'Missing or linked addon source file: {path}')
    for name in ('src', 'panel'):
        tree = SOURCE / name
        if tree.is_symlink() or not tree.is_dir():
            raise RuntimeError(f'Missing or linked addon source directory: {tree}')
        for root, dirs, files in os.walk(tree, followlinks=False):
            dirs[:] = [item for item in dirs if item != '__pycache__']
            for item in dirs:
                path = Path(root) / item
                if path.is_symlink() or not path.is_dir():
                    raise RuntimeError(f'Linked or invalid addon source: {path}')
            for item in files:
                if item.endswith('.pyc'):
                    continue
                path = Path(root) / item
                if path.is_symlink() or not path.is_file():
                    raise RuntimeError(f'Linked or invalid addon source: {path}')


def write(path, content, mode):
    temporary = path.with_name('.' + path.name + '.' + secrets.token_hex(5))
    try:
        temporary.write_text(content, encoding='utf-8')
        temporary.chmod(mode)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def route_text(release):
    # A unique, concrete path avoids PHP-FPM realpath/opcache entries left by
    # the previous target of the active symlink during addon upgrades.
    return '<?php\n// Managed by ' + ID + '\nrequire ' + repr(str(release / 'panel/index.php')) + ';\n'


def command_text():
    return ('#!/bin/sh\n# Managed by ' + ID + '\nexec /usr/bin/python3 -I ' +
            str(ACTIVE / 'src/reseller.py') + ' "$@"\n')


def sudo_text():
    return '# Managed by ' + ID + '\nhestiaweb ALL=(root) NOPASSWD: ' + str(COMMAND) + '\n'


def check_rollback_targets(release, old, previous_assets):
    """Refuse to replace or remove content introduced during a failed install."""
    check_release(release)
    if old is not None:
        check_release(old)
    check_file(COMMAND, '#!/bin/sh\n# Managed by ' + ID + '\n', command_text())
    check_file(SUDOERS, '# Managed by ' + ID + '\n', sudo_text())
    menus = [(release / 'panel/menu.js').read_text(encoding='utf-8')]
    if old is not None:
        menus.append((old / 'panel/menu.js').read_text(encoding='utf-8'))
    check_file(MENU, '// Managed by ' + ID + '\n', tuple(menus))
    if not ROUTE.exists():
        return
    if not owned_dir(ROUTE):
        raise RuntimeError(f'Refusing unmanaged directory: {ROUTE}')
    check_file_manager_routes()
    check_file_manager_tmp()
    unexpected = {item.name for item in ROUTE.iterdir()} - {
        MARKER, 'index.php', 'fm', *ASSETS, *RETIRED_ASSETS}
    if unexpected:
        raise RuntimeError(f'Refusing unexpected file in addon route: {ROUTE}')
    routes = (route_text(release), route_text(old)) if old is not None else (route_text(release),)
    check_file(ROUTE / 'index.php', '<?php\n// Managed by ' + ID + '\n', routes)
    for name in ASSETS:
        current = ('// Managed by ' + ID + '\n' +
                   (release / 'panel' / name).read_text(encoding='utf-8'))
        previous = previous_assets[name]
        accepted = (current, previous) if previous is not None else (current,)
        check_file(ROUTE / name, '// Managed by ' + ID + '\n', accepted)
    for name in RETIRED_ASSETS:
        previous = previous_assets[name]
        if previous is not None:
            check_file(ROUTE / name, '// Managed by ' + ID + '\n', previous)
        elif (ROUTE / name).exists() or (ROUTE / name).is_symlink():
            raise RuntimeError(f'Refusing unexpected retired asset: {ROUTE / name}')


def invalidate_panel_route():
    """Clear the panel PHP-FPM opcache entry before removing a prior release."""
    endpoint = Path('/run/hestia-php.sock')
    if not endpoint.is_socket():
        raise RuntimeError('Hestia PHP-FPM socket is unavailable for a safe addon upgrade.')
    fd, filename = tempfile.mkstemp(prefix='reseller-opcache-', suffix='.php', dir='/tmp')
    try:
        with os.fdopen(fd, 'w', encoding='ascii') as script:
            script.write('<?php\n$ok = function_exists("opcache_invalidate") && '
                         'opcache_invalidate(' + repr(str(ROUTE / 'index.php')) + ', true);\n'
                         'opcache_invalidate(__FILE__, true);\n'
                         'echo $ok ? "OK" : "FAIL";\n')
            os.fchown(script.fileno(), 0, pwd.getpwnam('hestiaweb').pw_gid)
            os.fchmod(script.fileno(), 0o640)

        def record(kind, payload):
            return struct.pack('!BBHHBB', 1, kind, 1, len(payload), 0, 0) + payload

        def length(value):
            return bytes([value]) if value < 128 else struct.pack('!I', value | 0x80000000)

        params = b''
        for name, value in (('SCRIPT_FILENAME', filename), ('SCRIPT_NAME', '/reseller-opcache.php'),
                            ('REQUEST_METHOD', 'GET'), ('SERVER_PROTOCOL', 'HTTP/1.1'),
                            ('GATEWAY_INTERFACE', 'CGI/1.1')):
            key, text = name.encode('ascii'), value.encode('utf-8')
            params += length(len(key)) + length(len(text)) + key + text
        request = (record(1, struct.pack('!HB5s', 1, 0, b'\0' * 5)) +
                   record(4, params) + record(4, b'') + record(5, b''))

        def read_exact(connection, size):
            data = b''
            while len(data) < size:
                block = connection.recv(size - len(data))
                if not block:
                    raise RuntimeError('Hestia PHP-FPM closed the opcache request.')
                data += block
            return data

        output = bytearray()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(10)
            connection.connect(str(endpoint))
            connection.sendall(request)
            while True:
                header = read_exact(connection, 8)
                version, kind, request_id, size, padding, _ = struct.unpack('!BBHHBB', header)
                if version != 1 or request_id != 1:
                    raise RuntimeError('Invalid Hestia PHP-FPM response.')
                payload = read_exact(connection, size)
                if padding:
                    read_exact(connection, padding)
                if kind == 6:
                    output.extend(payload)
                    if len(output) > 16384:
                        raise RuntimeError('Oversized Hestia PHP-FPM response.')
                elif kind == 3:
                    if len(payload) < 4 or struct.unpack('!I', payload[:4])[0] != 0:
                        raise RuntimeError('Hestia PHP-FPM rejected opcache invalidation.')
                    break
        if output.partition(b'\r\n\r\n')[2].strip() != b'OK':
            raise RuntimeError('Hestia PHP-FPM did not invalidate the addon route.')
    finally:
        os.unlink(filename)


def mkdir_owned(path, mode):
    if path.exists():
        if not owned_dir(path):
            raise RuntimeError(f'Refusing unmanaged directory: {path}')
    else:
        path.mkdir(mode=mode, parents=True)
        (path / MARKER).write_text(ID + '\n', encoding='utf-8')
    path.chmod(mode)


@contextmanager
def operation_lock():
    path = STATE / LOCK_NAME
    marker = '# Managed by ' + ID + '\n'
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        check_file(path, marker, marker)
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    else:
        os.write(fd, marker.encode('ascii'))
        os.fsync(fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise RuntimeError('Invalid addon operation lock.')
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError('Addon operation is in progress; retry after it finishes.') from exc
        yield
    finally:
        os.close(fd)


def cleanup_archive_staging():
    database = STATE / 'state.sqlite3'
    if not ACTIVE.is_symlink() or not database.is_file() or database.is_symlink():
        return
    connection = sqlite3.connect(f'file:{database}?mode=ro', uri=True)
    try:
        exists = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='archive_jobs'").fetchone()
        if not exists or not connection.execute('SELECT 1 FROM archive_jobs LIMIT 1').fetchone():
            return
    finally:
        connection.close()
    spec = importlib.util.spec_from_file_location('reseller_cleanup', ACTIVE / 'src/reseller.py')
    module = importlib.util.module_from_spec(spec)
    bytecode_was_disabled = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = bytecode_was_disabled
    service = module.Service(hestia=HESTIA, state=STATE)
    service.connect()
    try:
        rows = service.db.execute('SELECT * FROM archive_jobs').fetchall()
        if not hasattr(service, '_archive_alive'):
            # A release without the retired file worker cannot produce new file
            # jobs. Its predecessor completed cleanup before activation.
            for row in rows:
                if row['status'] not in ('done', 'failed') or 'staging needs administrator review' in row['message'].lower():
                    raise RuntimeError('Legacy file job needs administrator review.')
            return
        for row in rows:
            if service._archive_alive(row) or service._archive_worker_alive(row):
                raise RuntimeError('Archive operation is still running.')
            if row['status'] in ('done', 'failed'):
                if 'staging needs administrator review' in row['message'].lower():
                    raise RuntimeError('Archive staging needs administrator review before install or uninstall.')
                continue
            if row['status'] == 'running':
                try:
                    service._archive_cleanup(row)
                except (module.Refused, OSError, subprocess.TimeoutExpired) as exc:
                    raise RuntimeError('Archive staging needs administrator review before install or uninstall.') from exc
            service.db.execute("UPDATE archive_jobs SET status='failed', message='Job interrupted by addon maintenance.' WHERE id=?",
                               (row['id'],))
    finally:
        service.db.close()


def cleanup_database_export_staging(*, uninstall=False):
    database = STATE / 'state.sqlite3'
    if not database.is_file() or database.is_symlink():
        return
    spec = importlib.util.spec_from_file_location('reseller_db_cleanup', SOURCE / 'src/reseller.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    service = module.Service(hestia=HESTIA, state=STATE)
    service.connect()
    try:
        service._database_export_reconcile()
        rows = service.db.execute('SELECT * FROM database_export_jobs').fetchall()
        for row in rows:
            if row['status'] in ('queued', 'running') or service._database_export_lock_busy(row['id']):
                raise RuntimeError('Database export is still running.')
            try:
                if uninstall:
                    service._database_export_cleanup(row['id'])
                else:
                    service._database_native_cleanup(row)
            except (module.Refused, OSError) as exc:
                raise RuntimeError('Database export staging needs administrator review.') from exc
    finally:
        service.db.close()


def _install_locked():
    if not (HESTIA / 'web/inc/main.php').is_file() or not (HESTIA / 'bin/v-add-user').is_file():
        raise RuntimeError('Hestia installation not found.')
    if not (HESTIA / 'web/templates/includes/js.php').is_file():
        raise RuntimeError('Hestia custom script loader not found.')
    if ROUTE.parent.is_symlink() or COMMAND.parent.is_symlink():
        raise RuntimeError('Unexpected Hestia directory symlink.')
    if pwd.getpwnam('hestiaweb').pw_name != 'hestiaweb':
        raise RuntimeError('Hestia web service account not found.')
    check_targets()
    if MENU.parent.is_symlink() or not MENU.parent.is_dir():
        raise RuntimeError('Hestia custom script directory is unavailable.')
    mkdir_owned(RELEASES, 0o755)
    mkdir_owned(STATE, 0o700)
    mkdir_owned(FILEGATOR_TMP, 0o711)
    ensure_file_manager_request_lock()
    old = ACTIVE.resolve() if ACTIVE.is_symlink() else None
    # Run the old release's cleanup while its worker is still installed.
    cleanup_archive_staging()
    previous_assets = {
        name: (ROUTE / name).read_text(encoding='utf-8')
        if ROUTE.exists() and (ROUTE / name).is_file() else None
        for name in (*ASSETS, *RETIRED_ASSETS)
    }
    release = RELEASES / ('release-' + secrets.token_hex(8))
    release.mkdir(mode=0o755)
    route_written = False
    try:
        for directory in ('src', 'panel'):
            shutil.copytree(SOURCE / directory, release / directory,
                            ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        (release / 'tools').mkdir()
        shutil.copy2(SOURCE / 'tools/manage.py', release / 'tools/manage.py')
        shutil.copy2(SOURCE / 'addon.json', release / 'addon.json')
        for name in ('LICENSE', 'README.md'):
            shutil.copy2(SOURCE / name, release / name)
        (release / MARKER).write_text(RELEASE_MARKER_TEXT, encoding='utf-8')
        for root, dirs, files in os.walk(release):
            Path(root).chmod(0o755)
            for name in files:
                (Path(root) / name).chmod(0o644)
        php = HESTIA / 'php/bin/php'
        for path in sorted((release / 'panel').glob('*.php')) + sorted((release / 'src').glob('*.php')):
            result = subprocess.run([str(php), '-l', str(path)],
                                    capture_output=True, text=True, timeout=30)
            if result.returncode:
                raise RuntimeError('Addon PHP syntax check failed: ' + result.stdout + result.stderr)
        subprocess.run(['/usr/bin/python3', '-m', 'py_compile', str(release / 'src/reseller.py')],
                       check=True, timeout=30)
        shutil.rmtree(release / 'src/__pycache__', ignore_errors=True)
        (release / RELEASE_MANIFEST).write_text(
            json.dumps(release_inventory(release), sort_keys=True, separators=(',', ':')) + '\n',
            encoding='utf-8')
        # A complete release becomes active in one pointer switch.
        link = ACTIVE.with_name('.reseller-for-hestia-' + secrets.token_hex(5))
        link.symlink_to(release, target_is_directory=True)
        os.replace(link, ACTIVE)
        ROUTE.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        mkdir_owned(ROUTE, 0o755)
        write(ROUTE / 'index.php', route_text(release), 0o644)
        route_written = True
        for name in ASSETS:
            write(ROUTE / name,
                  '// Managed by ' + ID + '\n' + (release / 'panel' / name).read_text(encoding='utf-8'),
                  0o644)
        for name in RETIRED_ASSETS:
            path = ROUTE / name
            previous = previous_assets[name]
            if previous is not None:
                check_file(path, '// Managed by ' + ID + '\n', previous)
                path.unlink()
        write(COMMAND, command_text(), 0o755)
        write(MENU, (release / 'panel/menu.js').read_text(encoding='utf-8'), 0o644)
        cleanup_database_export_staging()
        temporary = SUDOERS.with_name('.' + SUDOERS.name + '.' + secrets.token_hex(5))
        try:
            temporary.write_text(sudo_text(), encoding='utf-8')
            temporary.chmod(0o440)
            subprocess.run(['/usr/sbin/visudo', '-c', '-f', str(temporary)],
                           check=True, capture_output=True, text=True, timeout=30)
            os.replace(temporary, SUDOERS)
        finally:
            temporary.unlink(missing_ok=True)
        if old is not None:
            invalidate_panel_route()
        try:
            for candidate in RELEASES.iterdir():
                if candidate not in (release, old) and candidate.is_dir() and owned_dir(candidate):
                    shutil.rmtree(candidate)
        except OSError as exc:
            print(f'Warning: old addon release needs cleanup: {exc}', file=sys.stderr)
        print('Installed Reseller for Hestia.')
    except Exception:
        rollback_invalidation_needed = False
        if ACTIVE.is_symlink() and ACTIVE.resolve() == release:
            try:
                check_rollback_targets(release, old, previous_assets)
            except (OSError, RuntimeError) as exc:
                raise RuntimeError('Install failed and addon files changed; review them before retrying.') from exc
            if old is not None and old.is_dir():
                restore = ACTIVE.with_name('.reseller-for-hestia-restore-' + secrets.token_hex(5))
                restore.symlink_to(old, target_is_directory=True)
                os.replace(restore, ACTIVE)
                write(ROUTE / 'index.php', route_text(old), 0o644)
                rollback_invalidation_needed = route_written
                for name in (*ASSETS, *RETIRED_ASSETS):
                    previous = previous_assets[name]
                    if previous is not None:
                        write(ROUTE / name, previous, 0o644)
                    else:
                        (ROUTE / name).unlink(missing_ok=True)
                if (old / 'panel/menu.js').is_file():
                    write(MENU, (old / 'panel/menu.js').read_text(encoding='utf-8'), 0o644)
            else:
                ACTIVE.unlink()
                for path in (MENU, COMMAND, SUDOERS):
                    path.unlink(missing_ok=True)
                if ROUTE.exists() and owned_dir(ROUTE):
                    shutil.rmtree(ROUTE)
        try:
            if rollback_invalidation_needed:
                invalidate_panel_route()
        except Exception:
            print('Warning: addon release retained until PHP-FPM cache clears.', file=sys.stderr)
        else:
            shutil.rmtree(release, ignore_errors=True)
        raise
    else:
        # Keep the prior release available through rollback, then retire it
        # after the new route and PHP-FPM cache have been validated.
        if old is not None and old != ACTIVE.resolve():
            try:
                shutil.rmtree(old)
            except OSError as exc:
                print(f'Warning: prior addon release needs cleanup: {exc}', file=sys.stderr)


def cleanup_failed_fresh_install():
    # Keep any unexpected state for review instead of deleting it.
    if RELEASES.is_symlink() or STATE.is_symlink() or FILEGATOR_TMP.is_symlink():
        return False
    if any(path.exists() or path.is_symlink()
           for path in (ACTIVE, ROUTE, MENU, COMMAND, SUDOERS)):
        return False
    if RELEASES.exists() and (not owned_dir(RELEASES) or
                              {entry.name for entry in RELEASES.iterdir()} != {MARKER}):
        return False
    if STATE.exists():
        entries = {entry.name for entry in STATE.iterdir()}
        if not owned_dir(STATE) or entries not in ({MARKER}, {MARKER, LOCK_NAME}):
            return False
        if LOCK_NAME in entries:
            check_file(STATE / LOCK_NAME, '# Managed by ' + ID + '\n',
                       '# Managed by ' + ID + '\n')
    if FILEGATOR_TMP.exists() and (not owned_dir(FILEGATOR_TMP) or
                                   {entry.name for entry in FILEGATOR_TMP.iterdir()} not in
                                   ({MARKER}, {MARKER, FILEGATOR_REQUEST_LOCK})):
        return False
    if FILEGATOR_TMP.exists() and (FILEGATOR_TMP / FILEGATOR_REQUEST_LOCK).exists():
        check_file_manager_request_lock(FILEGATOR_TMP / FILEGATOR_REQUEST_LOCK)
    for path in (RELEASES, STATE, FILEGATOR_TMP):
        if path.exists():
            if path == STATE:
                (path / LOCK_NAME).unlink(missing_ok=True)
            if path == FILEGATOR_TMP:
                (path / FILEGATOR_REQUEST_LOCK).unlink(missing_ok=True)
            (path / MARKER).unlink()
            path.rmdir()
    return True


def install():
    check_source()
    check_targets()
    previous = ACTIVE.resolve() if ACTIVE.is_symlink() else None
    gate_path = FILEGATOR_TMP / FILEGATOR_REQUEST_LOCK
    had_request_gate = gate_path.exists() or gate_path.is_symlink()
    fresh = not any(path.exists() or path.is_symlink()
                    for path in (ACTIVE, RELEASES, ROUTE, MENU, COMMAND, SUDOERS, STATE,
                                 FILEGATOR_TMP))
    try:
        mkdir_owned(STATE, 0o700)
        with operation_lock():
            with file_manager_request_gate():
                _install_locked()
    except Exception:
        if fresh:
            try:
                if not cleanup_failed_fresh_install():
                    print('Warning: incomplete addon installation needs review.', file=sys.stderr)
            except Exception as exc:
                print(f'Warning: incomplete addon installation needs review: {exc}',
                      file=sys.stderr)
        elif (previous is not None and not had_request_gate and
              ACTIVE.is_symlink() and ACTIVE.resolve() == previous):
            # A pre-gate release must be able to manage its own storage after
            # an upgrade rolls back. Leave the gate in place if any new route
            # request still has it open or if rollback did not restore the route.
            try:
                check_file(ROUTE / 'index.php', '<?php\n// Managed by ' + ID + '\n',
                           route_text(previous))
                with file_manager_request_gate():
                    check_file_manager_request_lock(gate_path)
                    gate_path.unlink()
            except Exception as exc:
                print(f'Warning: File Manager request lock needs review after rollback: {exc}',
                      file=sys.stderr)
        raise


def remaining_accounts():
    path = STATE / 'state.sqlite3'
    if not path.is_file() or path.is_symlink():
        return []
    connection = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
    try:
        names = [row[0] for row in connection.execute(
            'SELECT username FROM resellers UNION SELECT username FROM customers ORDER BY username')]
        if connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='operations'").fetchone():
            names.extend(row[0] for row in connection.execute('SELECT username FROM operations'))
        names = sorted(set(names))
        return [name for name in names if (HESTIA / 'data/users' / name / 'user.conf').is_file()]
    finally:
        connection.close()


def require_no_pending_changes():
    path = STATE / 'state.sqlite3'
    if not path.is_file() or path.is_symlink():
        return
    connection = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
    try:
        for table, label in (('web_ip_changes', 'WEB IP'),
                             ('mail_dkim_changes', 'DKIM selector')):
            exists = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                        'AND name=?', (table,)).fetchone()
            if exists and connection.execute(f'SELECT 1 FROM {table} LIMIT 1').fetchone():
                raise RuntimeError(f'Recover pending {label} changes before uninstalling the addon.')
    finally:
        connection.close()


def check_state_for_removal():
    if not STATE.exists():
        return
    database = STATE / 'state.sqlite3'
    if database.is_file() and not database.is_symlink():
        connection = sqlite3.connect(f'file:{database}?mode=ro', uri=True)
        try:
            has_sessions = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                              "AND name='terminal_sessions'").fetchone()
            if has_sessions and connection.execute('SELECT 1 FROM terminal_sessions LIMIT 1').fetchone():
                raise RuntimeError('Close Web Terminal sessions before uninstall.')
        finally:
            connection.close()
    allowed_files = {MARKER, LOCK_NAME, '.user-lifecycle.lock', '.ownership-map.lock',
                     'state.sqlite3',
                     'state.sqlite3-wal', 'state.sqlite3-shm'}
    allowed_dirs = {'uploads', 'terminals', 'database-exports'}
    for path in STATE.iterdir():
        if path.name in allowed_dirs:
            if path.is_symlink() or not path.is_dir():
                raise RuntimeError(f'Refusing unexpected addon state: {path}')
            if path.name == 'database-exports' and any(path.iterdir()):
                raise RuntimeError('Database export storage needs administrator review before uninstall.')
            if path.name == 'terminals' and any(path.iterdir()):
                raise RuntimeError('Close Web Terminal sessions before uninstall.')
            if path.name == 'uploads':
                database = STATE / 'state.sqlite3'
                if database.is_symlink() or not database.is_file():
                    raise RuntimeError('Upload state needs administrator review before uninstall.')
                connection = sqlite3.connect(f'file:{database}?mode=ro', uri=True)
                try:
                    exists = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                                "AND name='uploads'").fetchone()
                    tracked = ({row[0] for row in connection.execute('SELECT id FROM uploads')}
                               if exists else set())
                finally:
                    connection.close()
                for item in path.iterdir():
                    if (item.name not in tracked or not re.fullmatch(r'[a-f0-9]{32}', item.name) or
                            item.is_symlink() or not item.is_file()):
                        raise RuntimeError('Upload state needs administrator review before uninstall.')
                    info = item.stat()
                    if info.st_nlink != 1 or (os.name == 'posix' and info.st_uid != 0):
                        raise RuntimeError('Upload state needs administrator review before uninstall.')
            continue
        if path.name in allowed_files or re.fullmatch(r'customer-change-[A-Za-z][A-Za-z0-9_-]{0,29}\.lock', path.name):
            if path.is_symlink() or not path.is_file():
                raise RuntimeError(f'Refusing unexpected addon state: {path}')
            if path.name not in (MARKER, LOCK_NAME):
                info = path.stat()
                if info.st_nlink != 1 or (os.name == 'posix' and info.st_uid != 0):
                    raise RuntimeError(f'Refusing unexpected addon state: {path}')
                if path.name == '.ownership-map.lock' and (
                        info.st_size != 0 or stat.S_IMODE(info.st_mode) != 0o600):
                    raise RuntimeError(f'Refusing changed ownership lock: {path}')
            continue
        raise RuntimeError(f'Refusing unexpected addon state: {path}')


def _uninstall_locked():
    check_targets()
    require_no_pending_changes()
    cleanup_archive_staging()
    cleanup_database_export_staging(uninstall=True)
    check_state_for_removal()
    accounts = remaining_accounts()
    for path in (MENU, COMMAND, SUDOERS):
        path.unlink(missing_ok=True)
    if ROUTE.exists():
        shutil.rmtree(ROUTE)
    try:
        ROUTE.parent.rmdir()  # Only removes the shared directory if it is empty.
    except OSError:
        pass
    if ACTIVE.is_symlink():
        ACTIVE.unlink()
    if RELEASES.exists():
        shutil.rmtree(RELEASES)
    if STATE.exists():
        shutil.rmtree(STATE)
    if FILEGATOR_TMP.exists():
        shutil.rmtree(FILEGATOR_TMP)
    print('Removed addon code, route, menu, sudo rule and state.')
    if accounts:
        print('Native Hestia accounts retained: ' + ', '.join(accounts))


def uninstall():
    check_targets()
    if STATE.exists() and os.name == 'posix':
        with operation_lock():
            with file_manager_request_gate():
                _uninstall_locked()
    else:
        with file_manager_request_gate():
            _uninstall_locked()


def main():
    if os.geteuid() != 0:
        raise RuntimeError('Run as root.')
    if len(sys.argv) != 2 or sys.argv[1] not in ('install', 'check', 'uninstall'):
        raise RuntimeError('Usage: python3 tools/manage.py install|check|uninstall')
    {'install': install, 'check': check_installation,
     'uninstall': uninstall}[sys.argv[1]]()


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, sqlite3.Error, subprocess.CalledProcessError) as exc:
        print(f'Error: {exc}', file=sys.stderr)
        raise SystemExit(1)
