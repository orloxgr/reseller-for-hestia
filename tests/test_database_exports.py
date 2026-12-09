"""Crash recovery for database exports using a real subprocess and file lock."""

import importlib.util
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import types
import unittest


if os.name != 'posix':
    sys.modules.setdefault('pwd', types.SimpleNamespace(getpwnam=lambda username: None))
MODULE = Path(__file__).resolve().parents[1] / 'src/reseller.py'
spec = importlib.util.spec_from_file_location('reseller_db_test', MODULE)
reseller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reseller)


class DatabaseExportMigrationTests(unittest.TestCase):
    def test_existing_job_table_gains_backup_location_without_losing_jobs(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            db = sqlite3.connect(state / 'state.sqlite3')
            db.executescript('''
                CREATE TABLE database_export_jobs (
                    id TEXT PRIMARY KEY, reseller TEXT, customer TEXT, identity TEXT,
                    database_name TEXT, db_type TEXT, status TEXT, message TEXT,
                    pid INTEGER, created_at INTEGER, updated_at INTEGER
                );
                INSERT INTO database_export_jobs VALUES
                    ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','seller','client','identity',
                     'client_site','mysql','done','',NULL,1,1);
            ''')
            db.close()
            service = reseller.Service(state=state)
            service.connect()
            try:
                row = service.db.execute('SELECT id,backup_folder FROM database_export_jobs').fetchone()
                self.assertEqual((row['id'], row['backup_folder']), ('a' * 32, ''))
            finally:
                service.db.close()


class DatabaseExportIdentityTests(unittest.TestCase):
    def test_queued_job_cannot_use_recreated_customer_with_same_name(self):
        service = reseller.Service()
        row = dict(reseller='seller', customer='client', identity='original-account',
                   database_name='client_site', db_type='mysql')
        service.actor = lambda name: ('reseller', None)
        service.customer = lambda name, owner: {}
        service._resource = lambda name, kind, database: {database: {'TYPE': 'mysql'}}
        service.account = lambda name, role: ('replacement-account', {})
        with self.assertRaisesRegex(reseller.Refused, 'Customer identity changed'):
            service._database_export_source(row)
        service.account = lambda name, role: ('original-account', {})
        service._database_export_source(row)


def mount_namespace_available():
    if os.name != 'posix' or os.geteuid() != 0:
        return False
    try:
        result = subprocess.run(['/usr/bin/unshare', '--mount', '--propagation', 'private',
                                 '/bin/true'], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


@unittest.skipUnless(mount_namespace_available(), 'Root mount namespaces required')
class DatabaseExportCrashTests(unittest.TestCase):
    def test_native_child_keeps_export_busy_after_worker_kill(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            backup = root / 'backup'
            backup.mkdir(mode=0o700)
            native = root / 'hestia/bin/v-dump-database'
            native.parent.mkdir(parents=True)
            native.write_text(
                '#!/usr/bin/python3\n'
                'import os, pathlib, signal, time\n'
                'pathlib.Path(__file__).with_name("native-started").write_text("yes")\n'
                f'pathlib.Path({str(backup)!r}, "native-probe").write_text("temp")\n'
                'time.sleep(3)\n'
                'os.kill(os.getpid(), signal.SIGKILL)\n',
                encoding='utf-8')
            native.chmod(0o700)
            state = root / 'state'
            service = reseller.Service(hestia=root / 'hestia', state=state)
            service.connect()
            job_id = 'a' * 32
            now = int(time.time())
            service.db.execute('INSERT INTO database_export_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                               (job_id, 'seller', 'client', 'identity', 'client_site', 'mysql',
                                'queued', '', None, now, now, str(backup)))
            reader, writer = os.pipe()
            child = os.fork()
            if child == 0:
                os.close(reader)
                os.dup2(writer, 1)
                os.close(writer)
                service.db.close()
                worker = reseller.Service(hestia=root / 'hestia', state=state)
                worker.connect()
                worker.actor = lambda name: ('reseller', None)
                worker.customer = lambda name, owner: {}
                worker.account = lambda name, role: ('identity', {})
                worker._resource = lambda name, kind, database: {database: {'TYPE': 'mysql'}}
                worker._backup_folder = lambda: str(backup)
                try:
                    os._exit(worker.run_database_export_job(job_id))
                except BaseException:
                    os._exit(1)
            os.close(writer)
            try:
                with os.fdopen(reader, 'rb') as stream:
                    self.assertEqual(stream.readline(), b'READY\n')
                marker = native.with_name('native-started')
                stage = backup / ('.reseller-for-hestia-db-' + job_id)
                for _ in range(100):
                    if marker.exists() and (stage / 'native-probe').exists():
                        break
                    time.sleep(.05)
                self.assertTrue(marker.exists())
                self.assertEqual((stage / 'native-probe').read_text(), 'temp')
                self.assertFalse((backup / 'native-probe').exists())
                os.kill(child, 9)
                os.waitpid(child, 0)
                child = None
                service._database_export_reconcile()
                self.assertEqual(service.db.execute('SELECT status FROM database_export_jobs').fetchone()[0],
                                 'running')
                for _ in range(120):
                    if not service._database_export_lock_busy(job_id):
                        break
                    time.sleep(.05)
                self.assertFalse(service._database_export_lock_busy(job_id))
                service._database_export_reconcile()
                self.assertEqual(service.db.execute('SELECT status FROM database_export_jobs').fetchone()[0],
                                 'failed')
                self.assertFalse(service._database_export_path(job_id, '.part').exists())
                self.assertFalse(service._database_export_path(job_id, '.sql.gz').exists())
                self.assertFalse(service._database_export_path(job_id, '.lock').exists())
                self.assertFalse(stage.exists())
            finally:
                if child is not None:
                    os.kill(child, 9)
                    os.waitpid(child, 0)
                service.db.close()

    def test_power_loss_reconciles_job_private_native_staging(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            backup = root / 'backup'
            backup.mkdir(mode=0o700)
            service = reseller.Service(hestia=root / 'hestia', state=root / 'state')
            service.connect()
            try:
                job_id = 'b' * 32
                now = int(time.time()) - 120
                service.db.execute('INSERT INTO database_export_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                                   (job_id, 'seller', 'client', 'identity', 'client_site', 'mysql',
                                    'running', '', 999999, now, now, str(backup)))
                stage = backup / ('.reseller-for-hestia-db-' + job_id)
                stage.mkdir(mode=0o700)
                temporary_dump = stage / 'tmp.client_site.0123456789'
                temporary_dump.mkdir(mode=0o700)
                (temporary_dump / 'client_site.mysql.sql').write_text('partial native dump')
                service._database_export_path(job_id, '.part').write_bytes(b'partial gzip')
                service._database_export_path(job_id, '.lock').write_bytes(b'lock')
                service._database_export_reconcile()
                self.assertEqual(service.db.execute('SELECT status FROM database_export_jobs').fetchone()[0],
                                 'failed')
                self.assertFalse(stage.exists())
                self.assertFalse(service._database_export_path(job_id, '.part').exists())
                self.assertFalse(service._database_export_path(job_id, '.lock').exists())
            finally:
                service.db.close()

    def test_native_stage_symlink_is_never_followed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            backup = root / 'backup'
            backup.mkdir(mode=0o700)
            foreign = root / 'foreign'
            foreign.mkdir()
            (foreign / 'keep.txt').write_text('keep')
            service = reseller.Service(state=root / 'state')
            service.connect()
            try:
                job_id = 'd' * 32
                now = int(time.time()) - 120
                service.db.execute('INSERT INTO database_export_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                                   (job_id, 'seller', 'client', 'identity', 'client_site', 'mysql',
                                    'running', '', 999999, now, now, str(backup)))
                (backup / ('.reseller-for-hestia-db-' + job_id)).symlink_to(foreign, target_is_directory=True)
                service._database_export_reconcile()
                message = service.db.execute('SELECT message FROM database_export_jobs').fetchone()[0]
                self.assertIn('administrator review', message)
                self.assertEqual((foreign / 'keep.txt').read_text(), 'keep')
            finally:
                service.db.close()


if __name__ == '__main__':
    unittest.main()
