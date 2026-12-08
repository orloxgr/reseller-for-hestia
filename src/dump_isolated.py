#!/usr/bin/env python3
"""Run one native Hestia database dump with a job-private backup mount."""

import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def main():
    if os.geteuid() != 0 or len(sys.argv) != 6:
        return 1
    backup, stage, native = map(Path, sys.argv[1:4])
    customer, database = sys.argv[4:6]
    if (not all(path.is_absolute() and not path.is_symlink()
                for path in (backup, stage, native)) or
            not re.fullmatch(r'^[A-Za-z][A-Za-z0-9_-]{0,29}$', customer) or
            not re.fullmatch(r'^[A-Za-z0-9_]{1,63}$', database) or
            not re.fullmatch(r'^\.reseller-for-hestia-db-[a-f0-9]{32}$', stage.name)):
        return 1
    if os.readlink('/proc/self/ns/mnt') == os.readlink('/proc/1/ns/mnt'):
        return 1
    try:
        backup_info, stage_info, native_info = backup.stat(), stage.stat(), native.stat()
        if (stage.parent.resolve(strict=True) != backup.resolve(strict=True) or
                not stat.S_ISDIR(backup_info.st_mode) or backup_info.st_uid != 0 or
                not stat.S_ISDIR(stage_info.st_mode) or stage_info.st_uid != 0 or
                stat.S_IMODE(stage_info.st_mode) != 0o700 or
                not stat.S_ISREG(native_info.st_mode) or native_info.st_uid != 0):
            return 1
        subprocess.run(['/usr/bin/mount', '--bind', str(stage), str(backup)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        visible = backup.stat()
        if (visible.st_dev, visible.st_ino) != (stage_info.st_dev, stage_info.st_ino):
            return 1
        os.execv(str(native), [str(native), customer, database, '', 'gzip'])
    except (OSError, subprocess.SubprocessError):
        return 1
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
