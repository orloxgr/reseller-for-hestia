"""An active customer download must prevent ownership changes until it ends."""

import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest


if os.name != 'posix':
    sys.modules.setdefault('pwd', types.SimpleNamespace(getpwnam=lambda username: None))
MODULE = Path(__file__).resolve().parents[1] / 'src/reseller.py'
spec = importlib.util.spec_from_file_location('reseller_download_lock_test', MODULE)
reseller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reseller)


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                     'Customer file lock test requires root on Linux')
class DownloadTransferLockTests(unittest.TestCase):
    def test_backup_stream_blocks_customer_change_until_finished(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            backup = root / 'backups'
            backup.mkdir()
            content = b'x' * (4 * 1024 * 1024)
            (backup / 'backup.tar').write_bytes(content)
            state = root / 'state'
            request = dict(actor='seller', action='backup-download',
                           customer='client', backup='backup.tar')
            reader, writer = os.pipe()
            child = os.fork()
            if child == 0:
                os.close(reader)
                os.dup2(writer, 1)
                os.close(writer)
                try:
                    service = reseller.Service(state=state)
                    service.connect()
                    service.actor = lambda _actor: ('reseller', {})
                    service.customer = lambda _customer, _actor: {}
                    service._backup = lambda _customer, _name: ('backup.tar', {})
                    service._backup_folder = lambda: backup
                    service.stream_download(request, '--backup-download')
                    service.db.close()
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            os.close(writer)
            try:
                with os.fdopen(reader, 'rb', buffering=0) as stream:
                    header = json.loads(stream.readline())
                    self.assertEqual(header['size'], len(content))
                    transfer = reseller.Service(state=state)
                    with self.assertRaisesRegex(reseller.Refused,
                                                'Customer change is still running'):
                        with transfer._customer_change_lock('client'):
                            pass
                    self.assertEqual(stream.read(), content)
                _, status = os.waitpid(child, 0)
                child = None
                self.assertEqual(os.waitstatus_to_exitcode(status), 0)
                with transfer._customer_change_lock('client'):
                    pass
            finally:
                if child is not None:
                    os.kill(child, 9)
                    os.waitpid(child, 0)


if __name__ == '__main__':
    unittest.main()
