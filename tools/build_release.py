#!/usr/bin/env python3
"""Build a reproducible source archive and SHA-256 checksum for this addon."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / 'dist'
TOP_LEVEL = ('addon.json', 'LICENSE', 'README.md')
DIRECTORIES = {'src': ('.py', '.php'), 'panel': ('.php', '.js'),
               'tools': ('.py', '.sh'), 'tests': ('.py',)}


def files():
    for name in TOP_LEVEL:
        path = ROOT / name
        if path.is_symlink() or not path.is_file():
            raise RuntimeError(f'Missing or linked release file: {name}')
        yield path
    for directory, suffixes in DIRECTORIES.items():
        paths = sorted(path for path in (ROOT / directory).iterdir()
                       if path.is_file() and path.suffix in suffixes
                       and (directory != 'tests' or path.name.startswith('test_')))
        if not paths:
            raise RuntimeError(f'No release files in {directory}')
        for path in paths:
            if path.is_symlink():
                raise RuntimeError(f'Linked release file: {path}')
            yield path


def main():
    manifest = json.loads((ROOT / 'addon.json').read_text(encoding='utf-8'))
    version = manifest.get('version')
    if not isinstance(version, str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        raise RuntimeError('Invalid addon version.')
    name = f'reseller-for-hestia-{version}'
    OUTPUT.mkdir(exist_ok=True)
    archive_path = OUTPUT / (name + '.tar.gz')
    with archive_path.open('wb') as output:
        with gzip.GzipFile(filename='', mode='wb', fileobj=output, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode='w', format=tarfile.PAX_FORMAT) as archive:
                for path in files():
                    payload = path.read_bytes()
                    relative = path.relative_to(ROOT).as_posix()
                    info = tarfile.TarInfo(name + '/' + relative)
                    info.size = len(payload)
                    info.mtime = 0
                    info.mode = 0o644
                    info.uid = info.gid = 0
                    info.uname = info.gname = ''
                    archive.addfile(info, io.BytesIO(payload))
    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    (OUTPUT / (archive_path.name + '.sha256')).write_text(
        f'{digest}  {archive_path.name}\n', encoding='ascii')
    print(archive_path)
    print('SHA256 ' + digest)


if __name__ == '__main__':
    main()
