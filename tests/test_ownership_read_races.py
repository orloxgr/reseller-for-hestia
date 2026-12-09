"""Ownership cannot change while a reseller response is being assembled."""

import importlib.util
import os
from pathlib import Path
import select
import sqlite3
import sys
import tempfile
import types
import unittest


if os.name != 'posix':
    sys.modules.setdefault('pwd', types.SimpleNamespace(getpwnam=lambda username: None))
MODULE = Path(__file__).resolve().parents[1] / 'src/reseller.py'
spec = importlib.util.spec_from_file_location('reseller_ownership_read_test', MODULE)
reseller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reseller)


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                     'Cross-process customer and SQLite locks require root on Linux')
class OwnershipReadRaceTests(unittest.TestCase):
    def _blocked_request(self, root, request, method):
        ready_read, ready_write = os.pipe()
        release_read, release_write = os.pipe()
        child = os.fork()
        if child == 0:
            os.close(ready_read)
            os.close(release_write)
            try:
                service = reseller.Service(state=root / 'state')
                service.connect()
                service.actor = lambda _actor: ('reseller', {})
                service.customer = lambda _customer, _actor: {}

                def blocked(*_args):
                    os.write(ready_write, b'R')
                    if os.read(release_read, 1) != b'G':
                        raise RuntimeError('Test release was not received.')
                    return {}

                setattr(service, method, blocked)
                service.dispatch(request)
                service.db.close()
                os._exit(0)
            except BaseException:
                os._exit(1)
        os.close(ready_write)
        os.close(release_read)
        readable, _, _ = select.select([ready_read], [], [], 10)
        signal = os.read(ready_read, 1) if readable else b''
        os.close(ready_read)
        if signal != b'R':
            os.close(release_write)
            try:
                os.kill(child, 9)
            except ProcessLookupError:
                pass
            os.waitpid(child, 0)
            self.fail('The child request did not reach its read barrier.')
        return child, release_write

    def test_customer_resource_read_blocks_transfer_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            child, release = self._blocked_request(
                root, dict(actor='seller', action='resource-list', customer='client', kind='web'),
                'resources')
            try:
                contender = reseller.Service(state=root / 'state')
                with self.assertRaisesRegex(reseller.Refused,
                                            'Customer change is still running'):
                    with contender._customer_change_lock('client'):
                        pass
            finally:
                os.write(release, b'G')
                os.close(release)
                _, status = os.waitpid(child, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            with contender._customer_change_lock('client'):
                pass

    def test_inventory_read_blocks_ownership_database_change(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            child, release = self._blocked_request(
                root, dict(actor='seller', action='inventory'), 'inventory')
            try:
                connection = sqlite3.connect(root / 'state/state.sqlite3', timeout=0)
                try:
                    with self.assertRaisesRegex(sqlite3.OperationalError, 'locked'):
                        connection.execute('BEGIN IMMEDIATE')
                finally:
                    connection.close()
            finally:
                os.write(release, b'G')
                os.close(release)
                _, status = os.waitpid(child, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            connection = sqlite3.connect(root / 'state/state.sqlite3', timeout=0)
            try:
                connection.execute('BEGIN IMMEDIATE')
                connection.execute('ROLLBACK')
            finally:
                connection.close()


if __name__ == '__main__':
    unittest.main()
