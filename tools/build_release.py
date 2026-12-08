#!/usr/bin/env python3
"""Build a reproducible source archive and SHA-256 checksum for this addon."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / 'dist'
TOP_LEVEL = ('addon.json', 'LICENSE', 'README.md')
DIRECTORIES = {'tools': ('.py', '.sh'), 'tests': ('.py',)}


def tracked_files():
    root = subprocess.run(['git', 'rev-parse', '--show-toplevel'], cwd=ROOT,
                          capture_output=True, text=True, check=True).stdout.strip()
    if Path(root).resolve() != ROOT.resolve():
        raise RuntimeError('Build from the addon Git repository root.')
    result = subprocess.run(['git', 'ls-files', '-z'], cwd=ROOT,
                            capture_output=True, check=True)
    return {os.fsdecode(name) for name in result.stdout.split(b'\0') if name}


def files(tracked):
    for name in TOP_LEVEL:
        path = ROOT / name
        if path.is_symlink() or not path.is_file():
            raise RuntimeError(f'Missing or linked release file: {name}')
        if name not in tracked:
            raise RuntimeError(f'Untracked release file: {name}')
        yield path
    # The installer copies these whole trees. Include every file it would copy,
    # and refuse local files that could otherwise enter an installed release.
    for directory in ('src', 'panel'):
        root = ROOT / directory
        if root.is_symlink() or not root.is_dir():
            raise RuntimeError(f'Missing or linked release directory: {directory}')
        paths = []
        for path in sorted(root.rglob('*')):
            relative = path.relative_to(root)
            if '__pycache__' in relative.parts or path.name.endswith('.pyc'):
                continue
            if path.is_symlink():
                raise RuntimeError(f'Linked release file: {path}')
            if path.is_dir():
                continue
            if not path.is_file():
                raise RuntimeError(f'Unsupported release file: {path}')
            if path.relative_to(ROOT).as_posix() not in tracked:
                raise RuntimeError(f'Untracked release file: {path}')
            paths.append(path)
        if not paths:
            raise RuntimeError(f'No release files in {directory}')
        present = {path.relative_to(ROOT).as_posix() for path in paths}
        expected = {name for name in tracked if name.startswith(directory + '/')
                    and '__pycache__' not in Path(name).parts
                    and not name.endswith('.pyc')}
        if missing := expected - present:
            raise RuntimeError(f'Missing tracked release file: {sorted(missing)[0]}')
        for path in paths:
            yield path
    for directory, suffixes in DIRECTORIES.items():
        root = ROOT / directory
        if root.is_symlink() or not root.is_dir():
            raise RuntimeError(f'Missing or linked release directory: {directory}')
        paths = sorted(path for path in root.iterdir()
                       if path.is_file() and path.suffix in suffixes
                       and (directory != 'tests' or path.name.startswith('test_')))
        if not paths:
            raise RuntimeError(f'No release files in {directory}')
        for path in paths:
            if path.is_symlink():
                raise RuntimeError(f'Linked release file: {path}')
            if path.relative_to(ROOT).as_posix() not in tracked:
                raise RuntimeError(f'Untracked release file: {path}')
            yield path


def main():
    manifest = json.loads((ROOT / 'addon.json').read_text(encoding='utf-8'))
    version = manifest.get('version')
    if not isinstance(version, str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        raise RuntimeError('Invalid addon version.')
    name = f'reseller-for-hestia-{version}'
    selected = list(files(tracked_files()))
    OUTPUT.mkdir(exist_ok=True)
    archive_path = OUTPUT / (name + '.tar.gz')
    fd, temporary_name = tempfile.mkstemp(prefix='.reseller-release-', suffix='.tmp', dir=OUTPUT)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, 'wb') as output:
            with gzip.GzipFile(filename='', mode='wb', fileobj=output, mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode='w', format=tarfile.PAX_FORMAT) as archive:
                    for path in selected:
                        payload = path.read_bytes()
                        relative = path.relative_to(ROOT).as_posix()
                        info = tarfile.TarInfo(name + '/' + relative)
                        info.size = len(payload)
                        info.mtime = 0
                        info.mode = 0o644
                        info.uid = info.gid = 0
                        info.uname = info.gname = ''
                        archive.addfile(info, io.BytesIO(payload))
        os.replace(temporary, archive_path)
    finally:
        temporary.unlink(missing_ok=True)
    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    (OUTPUT / (archive_path.name + '.sha256')).write_text(
        f'{digest}  {archive_path.name}\n', encoding='ascii')
    print(archive_path)
    print('SHA256 ' + digest)


if __name__ == '__main__':
    main()
