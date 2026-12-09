"""Security checks that do not require a running Hestia server."""

import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import time
import types
import unittest
from unittest import mock


if os.name != 'posix':
    sys.modules.setdefault('pwd', types.SimpleNamespace(getpwnam=lambda username: None))
MODULE = Path(__file__).resolve().parents[1] / 'src/reseller.py'
spec = importlib.util.spec_from_file_location('reseller', MODULE)
reseller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reseller)


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        hestia = root / 'hestia'
        packages = hestia / 'data/packages'
        packages.mkdir(parents=True)
        for name in ('basic', 'premium'):
            (packages / (name + '.pkg')).write_text('')
        self.accounts = {
            'admin': ('admin-1', {'ROLE': 'admin'}),
            'resellerone': ('reseller-1', {'ROLE': 'user', 'SUSPENDED': 'no'}),
            'resellertwo': ('reseller-2', {'ROLE': 'user', 'SUSPENDED': 'no'}),
            'clientone': ('client-1', {'ROLE': 'user', 'PACKAGE': 'basic', 'SUSPENDED': 'no',
                                      'NAME': 'Owned Customer', 'CONTACT': 'owned@example.test',
                                      'U_WEB_DOMAINS': '2', 'U_DISK': '128',
                                      'DNS_DOMAINS': 'unlimited', 'U_DNS_DOMAINS': '0',
                                      'MAIL_DOMAINS': 'unlimited', 'U_MAIL_DOMAINS': '0'}),
            'clienttwo': ('client-2', {'ROLE': 'user', 'PACKAGE': 'basic', 'SUSPENDED': 'no',
                                      'NAME': 'Foreign Customer', 'CONTACT': 'foreign@example.test',
                                      'DNS_DOMAINS': 'unlimited', 'U_DNS_DOMAINS': '0',
                                      'MAIL_DOMAINS': 'unlimited', 'U_MAIL_DOMAINS': '0'}),
        }
        self.commands = []
        self.service = reseller.Service(hestia=hestia, state=root / 'state',
                                        runner=lambda *args: self.commands.append(args),
                                        identity=lambda username: self.accounts[username] if username in self.accounts
                                        else (_ for _ in ()).throw(reseller.Refused('missing account')))
        self.service.connect()
        self.addCleanup(self.service.db.close)
        self.service.db.execute('INSERT INTO resellers VALUES (?,?,?,?)',
                                ('resellerone', 'reseller-1', json.dumps(['basic']), 1))
        self.service.db.execute('INSERT INTO resellers VALUES (?,?,?,?)',
                                ('resellertwo', 'reseller-2', json.dumps(['premium']), 1))
        self.service.db.execute('INSERT INTO customers VALUES (?,?,?)',
                                ('clientone', 'resellerone', 'client-1'))
        self.service.db.execute('INSERT INTO customers VALUES (?,?,?)',
                                ('clienttwo', 'resellertwo', 'client-2'))
        fm_root = root / 'filegator-tmp'
        fm_root.mkdir(mode=0o711)
        (fm_root / '.addon-owner').write_text('reseller-for-hestia\nmanifest-v1\n')
        (fm_root / '.requests.lock').write_text('# Managed by reseller-for-hestia\n')
        if os.name == 'posix' and os.geteuid() == 0:
            os.chown(fm_root / '.requests.lock', 0, reseller.pwd.getpwnam('hestiaweb').pw_gid)
        (fm_root / '.requests.lock').chmod(0o640)
        fm_patch = mock.patch.object(reseller, 'FILEGATOR_TMP', fm_root)
        fm_patch.start()
        self.addCleanup(fm_patch.stop)

    def request(self, actor, action, **fields):
        return self.service.dispatch(dict(actor=actor, action=action, **fields))

    def test_malformed_action_is_refused_without_running_hestia_commands(self):
        for action in (None, {}, [], 0, '', 'a' * 65):
            with self.subTest(action=action), self.assertRaisesRegex(reseller.Refused,
                                                                      'Invalid action'):
                self.request('resellerone', action)
        self.assertEqual(self.commands, [])

    def test_malformed_resource_kind_is_refused_without_running_hestia_commands(self):
        for kind in (None, {}, [], 0, '', 'a' * 65):
            with self.subTest(kind=kind), self.assertRaisesRegex(reseller.Refused,
                                                                  'Unknown customer service'):
                self.request('resellerone', 'resource-list', customer='clientone', kind=kind)
        self.assertEqual(self.commands, [])

    @unittest.skipUnless(os.name == 'posix', 'Linux file locks required')
    def test_native_user_lifecycle_calls_are_spaced_across_requests(self):
        now = [1000.0]
        sleeps = []
        def advance(seconds):
            sleeps.append(seconds)
            now[0] += seconds
        with mock.patch.object(reseller.time, 'time', side_effect=lambda: now[0]), \
             mock.patch.object(reseller.time, 'sleep', side_effect=advance):
            with self.service._user_lifecycle_gate():
                self.commands.append(('v-add-user', 'one'))
            with self.service._user_lifecycle_gate():
                self.commands.append(('v-delete-user', 'two'))
        self.assertEqual(self.commands, [('v-add-user', 'one'), ('v-delete-user', 'two')])
        self.assertEqual(sleeps, [3.0])
        self.assertTrue((self.service.state / '.user-lifecycle.lock').is_file())

    @unittest.skipUnless(os.name == 'posix', 'Native panel route symlinks require Linux')
    def test_native_file_manager_route_requires_customer_ownership(self):
        (self.service.hestia / 'conf').mkdir()
        (self.service.hestia / 'conf/hestia.conf').write_text("FILE_MANAGER='true'\n")
        panel = Path(self.temporary.name) / 'panel-route'
        panel.mkdir()
        (panel / '.addon-owner').write_text('reseller-for-hestia\nmanifest-v1\n')
        storage = Path(self.temporary.name) / 'filegator-tmp'
        home = Path(self.temporary.name) / 'customer-home'
        home.mkdir()
        account = types.SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
        def file_context(*_):
            return 'clientone', account, os.open(home, os.O_PATH | os.O_DIRECTORY)
        with mock.patch.object(reseller, 'FILEGATOR_ROUTES', panel / 'fm'), \
             mock.patch.object(reseller, 'FILEGATOR_TMP', storage), \
             mock.patch.object(reseller.pwd, 'getpwnam', return_value=account), \
             mock.patch.object(self.service, '_file_context', side_effect=file_context):
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'file-manager-open', customer='clienttwo')
            self.assertFalse((panel / 'fm').exists())
            opened = self.request('resellerone', 'file-manager-open', customer='clientone')
            self.assertEqual(opened['url'], '/plugins/reseller/fm/clientone/')
            self.assertTrue(Path(opened['tmp_path']).is_dir())
            self.assertEqual(Path(opened['tmp_path']).stat().st_mode & 0o777, 0o700)
            link = panel / 'fm/clientone/index.php'
            self.assertTrue(link.is_symlink())
            self.assertEqual(os.readlink(link), '../../index.php')
            self.assertTrue((home / '.ssh').is_dir())
            self.assertEqual(self.request('resellerone', 'file-manager-access',
                                          customer='clientone')['customer'], 'clientone')
            with self.assertRaises(reseller.Refused):
                self.request('resellertwo', 'file-manager-access', customer='clientone')
            (self.service.hestia / 'conf/hestia.conf').write_text("FILE_MANAGER='false'\n")
            with self.assertRaisesRegex(reseller.Refused, 'disabled'):
                self.request('resellerone', 'file-manager-access', customer='clientone')
            (self.service.hestia / 'conf/hestia.conf').write_text("FILE_MANAGER='true'\n")
            cache = Path(opened['tmp_path'])
            (cache / 'temporary-upload').write_text('test')
            self.service._retire_file_manager_context('resellerone', 'clientone', 'client-1',
                                                      remove_route=True)
            self.assertFalse(cache.exists())
            self.assertFalse((panel / 'fm').exists())
            opened = self.request('resellerone', 'file-manager-open', customer='clientone')
            link = panel / 'fm/clientone/index.php'
            link.unlink()
            link.write_text('unmanaged')
            with self.assertRaisesRegex(reseller.Refused, 'route changed'):
                self.request('resellerone', 'file-manager-open', customer='clientone')

    def test_existing_archive_jobs_gain_batch_column_without_losing_history(self):
        legacy_state = Path(self.temporary.name) / 'legacy-state'
        legacy_state.mkdir()
        legacy_db = sqlite3.connect(legacy_state / 'state.sqlite3')
        legacy_db.execute("CREATE TABLE archive_jobs (id TEXT PRIMARY KEY, reseller TEXT NOT NULL, "
                          "customer TEXT NOT NULL, identity TEXT NOT NULL, "
                          "action TEXT NOT NULL CHECK(action IN ('fs-archive-create', 'fs-archive-extract')), "
                          "path TEXT NOT NULL, destination TEXT NOT NULL, status TEXT NOT NULL, "
                          "message TEXT NOT NULL, pid INTEGER, created_at INTEGER NOT NULL, "
                          "updated_at INTEGER NOT NULL)")
        legacy_db.execute('INSERT INTO archive_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                          ('a' * 32, 'resellerone', 'clientone', 'client-1',
                           'fs-archive-create', 'data', 'data.zip', 'done', '', None, 1, 1))
        legacy_db.commit()
        legacy_db.close()
        migrated = reseller.Service(hestia=self.service.hestia, state=legacy_state)
        migrated.connect()
        self.addCleanup(migrated.db.close)
        record = migrated.db.execute('SELECT path,paths_json FROM archive_jobs').fetchone()
        self.assertEqual((record['path'], record['paths_json']), ('data', None))
        migrated.db.execute('INSERT INTO archive_jobs '
                            '(id,reseller,customer,identity,action,path,destination,status,message,pid,created_at,updated_at,paths_json) '
                            'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                            ('b' * 32, 'resellerone', 'clientone', 'client-1',
                             'fs-batch-copy', 'data', 'destination', 'done', '', None, 2, 2,
                             json.dumps(['data'])))
        self.assertEqual(migrated.db.execute('SELECT COUNT(*) FROM archive_jobs').fetchone()[0], 2)

    def test_disabled_native_services_are_not_treated_as_enabled(self):
        path = self.service.hestia / 'conf/hestia.conf'
        path.parent.mkdir(parents=True)
        path.write_text("WEB_SYSTEM='nginx'\nDNS_SYSTEM='no'\nMAIL_SYSTEM='exim4'\n")
        enabled = self.service.services()
        self.assertTrue(enabled['web'])
        self.assertTrue(enabled['mail'])
        self.assertFalse(enabled['dns'])
        self.assertFalse(enabled['db'])

    def test_foreign_customer_cannot_be_read_or_mutated(self):
        inventory = self.request('resellerone', 'inventory')
        self.assertEqual([item['username'] for item in inventory['customers']], ['clientone'])
        self.assertEqual(inventory['customers'][0]['name'], 'Owned Customer')
        self.assertEqual(inventory['customers'][0]['email'], 'owned@example.test')
        self.assertEqual(inventory['customers'][0]['web_count'], '2')
        self.assertEqual(inventory['customers'][0]['disk_used'], '128')
        self.assertNotIn('foreign@example.test', json.dumps(inventory))
        for action in ('suspend', 'unsuspend', 'delete-customer', 'change-package',
                       'fs-list', 'account-view', 'account-change'):
            with self.subTest(action=action), self.assertRaises(reseller.Refused):
                self.request('resellerone', action, customer='clienttwo', package='basic', confirm='clienttwo')
        self.assertEqual(self.commands, [])

    def test_aggregate_resources_only_reads_owned_customers(self):
        self.service.db.execute('UPDATE resellers SET max_users=2 WHERE username=?',
                                ('resellerone',))
        self.accounts['clientthree'] = ('client-3', {'ROLE': 'user', 'PACKAGE': 'basic',
                                                    'SUSPENDED': 'no'})
        self.service.db.execute('INSERT INTO customers VALUES (?,?,?)',
                                ('clientthree', 'resellerone', 'client-3'))
        calls = []
        def native_resources(username, kind):
            calls.append((username, kind))
            if username == 'clientone':
                return {'site-%02d.example' % index: {'IP': '192.0.2.1', 'SSL': 'yes'}
                        for index in range(51)}
            if username == 'clientthree':
                return {'second.example': {'IP': '192.0.2.2', 'SSL': 'no'}}
            self.fail('Foreign customer resources were requested')
        with mock.patch.object(self.service, 'services', return_value={'web': True}), \
             mock.patch.object(self.service, '_resource', side_effect=native_resources):
            first = self.request('resellerone', 'resource-list-all', kind='web')
            last = self.request('resellerone', 'resource-list-all', kind='web', page=1)
            self.assertEqual((first['total'], len(first['rows']), last['total'], len(last['rows'])),
                             (52, 50, 52, 2))
            self.assertEqual([(row['customer'], row['name']) for row in last['rows']],
                             [('clientone', 'site-50.example'), ('clientthree', 'second.example')])
            filtered = self.request('resellerone', 'resource-list-all', kind='web', query='SECOND')
            self.assertEqual([(row['customer'], row['name']) for row in filtered['rows']],
                             [('clientthree', 'second.example')])
            foreign = self.request('resellerone', 'resource-list-all', kind='web', query='clienttwo')
            self.assertEqual((foreign['rows'], foreign['total']), ([], 0))
            self.assertEqual(calls, [('clientone', 'web'), ('clientthree', 'web')] * 4)
            with self.assertRaises(reseller.Refused):
                self.request('admin', 'resource-list-all', kind='web')
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-list-all', kind='account')
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-list-all', kind='web', page=-1)
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-list-all', kind='web', query='bad\nsearch')
            self.assertEqual(calls, [('clientone', 'web'), ('clientthree', 'web')] * 4)

    def test_aggregate_resources_rejects_replaced_account_during_native_read(self):
        def replaced_account(username, kind):
            self.assertEqual((username, kind), ('clientone', 'web'))
            self.accounts['clientone'] = ('replacement-identity',
                                          {'ROLE': 'user', 'SUSPENDED': 'no'})
            return {'replacement.example': {'IP': '192.0.2.1'}}

        with mock.patch.object(self.service, 'services', return_value={'web': True}), \
             mock.patch.object(self.service, '_resource', side_effect=replaced_account):
            result = self.request('resellerone', 'resource-list-all', kind='web')
        self.assertEqual(result['rows'], [])
        self.assertEqual(result['total'], 0)
        self.assertEqual(result['unavailable_customers'], ['clientone'])

    def test_aggregate_resources_can_reach_items_after_page_1000(self):
        items = {f'site-{index:05d}.test': {'IP': '192.0.2.1'}
                 for index in range(50_052)}
        with mock.patch.object(self.service, 'services', return_value={'web': True}), \
             mock.patch.object(self.service, '_resource', return_value={}), \
             mock.patch.object(self.service, '_public_resource', return_value=items):
            result = self.request('resellerone', 'resource-list-all', kind='web', page=1001)
        self.assertEqual(result['total'], 50_052)
        self.assertEqual([row['name'] for row in result['rows']],
                         ['site-50050.test', 'site-50051.test'])
        self.assertTrue(all(row['customer'] == 'clientone' for row in result['rows']))

    def test_aggregate_resources_supports_each_owned_service(self):
        calls = []

        def native_resources(username, kind):
            calls.append((username, kind))
            self.assertEqual(username, 'clientone')
            return {kind + '-owned': {'SUSPENDED': 'no'}}

        for kind in ('web', 'dns', 'mail', 'db', 'backup'):
            with self.subTest(kind=kind), \
                 mock.patch.object(self.service, 'services', return_value={kind: True}), \
                 mock.patch.object(self.service, '_resource', side_effect=native_resources), \
                 mock.patch.object(self.service, '_backup_folder', return_value='/backup'), \
                 mock.patch.object(self.service, '_backup_cached', return_value=False):
                result = self.request('resellerone', 'resource-list-all', kind=kind)
                self.assertEqual((result['total'], result['rows'][0]['customer'],
                                  result['rows'][0]['name']),
                                 (1, 'clientone', kind + '-owned'))
                if kind == 'backup':
                    self.assertFalse(result['rows'][0]['item']['CACHED'])
        self.assertEqual(calls, [('clientone', kind)
                                 for kind in ('web', 'dns', 'mail', 'db', 'backup')])

        cron_calls = []
        native_dispatch = self.service._dispatch

        def cron_jobs(request):
            if request['action'] == 'resource-list-all':
                return native_dispatch(request)
            cron_calls.append(request)
            self.assertEqual((request['action'], request['customer']), ('cron-list', 'clientone'))
            return {'jobs': {'1': {'CMD': 'echo owned'}}}

        with mock.patch.object(self.service, 'services', return_value={'cron': True}), \
             mock.patch.object(self.service, '_dispatch', side_effect=cron_jobs):
            result = self.request('resellerone', 'resource-list-all', kind='cron')
        self.assertEqual((result['total'], result['rows'][0]['customer'],
                          result['rows'][0]['name']), (1, 'clientone', '1'))
        self.assertEqual(len(cron_calls), 1)

    def test_web_alias_dns_sync_only_adds_an_exact_owned_record(self):
        web = {'ALIAS': 'www.site.example', 'IP': '192.0.2.10'}
        zone = {'site.example': {'SUSPENDED': 'no'}}
        records = {}
        with mock.patch.object(self.service, 'services', return_value={'dns': True}), \
             mock.patch.object(self.service, '_web_domain', return_value=web), \
             mock.patch.object(self.service, '_resource', return_value=zone), \
             mock.patch.object(self.service, '_web_ips', return_value={'192.0.2.10': '203.0.113.10'}), \
             mock.patch.object(self.service, '_json_cli', return_value=records):
            self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                         operation='alias-add', domain='site.example', alias='blog.site.example',
                         sync_dns='yes')
            self.assertEqual(self.commands[-2:], [
                ('v-add-web-domain-alias', 'clientone', 'site.example', 'blog.site.example', 'yes'),
                ('v-add-dns-record', 'clientone', 'site.example', 'blog', 'A', '203.0.113.10')])
            self.commands.clear()

            records['1'] = {'RECORD': 'blog', 'TYPE': 'CNAME', 'VALUE': 'foreign.example'}
            with self.assertRaisesRegex(reseller.Refused, 'existing DNS record'):
                self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                             operation='alias-add', domain='site.example', alias='blog.site.example',
                             sync_dns='yes')
            self.assertEqual(self.commands, [])
            records.clear()

            with self.assertRaisesRegex(reseller.Refused, 'separately in the DNS tab'):
                self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                             operation='alias-add', domain='site.example', alias='other.example',
                             sync_dns='yes')
            self.assertEqual(self.commands, [])

            self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                         operation='alias-dns-add', domain='site.example', alias='www.site.example')
            self.assertEqual(self.commands, [
                ('v-add-dns-record', 'clientone', 'site.example', 'www', 'A', '203.0.113.10')])
            self.commands.clear()
            records['2'] = {'RECORD': 'www', 'TYPE': 'A', 'VALUE': '203.0.113.10',
                            'SUSPENDED': 'no'}
            self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                         operation='alias-dns-add', domain='site.example', alias='www.site.example')
            self.assertEqual(self.commands, [])

            self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                         operation='alias-delete', domain='site.example', alias='www.site.example',
                         confirm='www.site.example')
            self.assertEqual(self.commands, [
                ('v-delete-web-domain-alias', 'clientone', 'site.example', 'www.site.example', 'yes')])
            self.commands.clear()

            def failing_dns(*args):
                self.commands.append(args)
                if args[0] == 'v-add-dns-record':
                    raise reseller.Refused('Native DNS limit reached.')

            with mock.patch.object(self.service, 'runner', side_effect=failing_dns), \
                 self.assertRaisesRegex(reseller.Refused, 'WEB alias was added, but DNS was not'):
                self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                             operation='alias-add', domain='site.example', alias='new.site.example',
                             sync_dns='yes')
            self.assertEqual(self.commands[0],
                             ('v-add-web-domain-alias', 'clientone', 'site.example',
                              'new.site.example', 'yes'))
            with self.assertRaises(reseller.Refused):
                self.request('resellertwo', 'resource-change', customer='clientone', kind='web',
                             operation='alias-dns-add', domain='site.example', alias='www.site.example')

    def test_incremental_snapshots_follow_admin_policy_and_customer_ownership(self):
        key = self.service.hestia / 'data/users/clientone/restic.conf'
        key.parent.mkdir(parents=True)
        key.write_text('fixture only')
        snapshot = 'a' * 64
        data = json.dumps([dict(id=snapshot, short_id='a' * 8,
                                time='2026-01-01T00:00:00Z', hostname='lab.example')])
        root_path = '/home/clientone'
        proof = root_path + '/proof.txt'
        files = '\n'.join(json.dumps(item) for item in (
            dict(message_type='snapshot', id=snapshot),
            dict(message_type='node', path=root_path, type='dir'),
            dict(message_type='node', path=root_path + '/conf', type='dir'),
            dict(message_type='node', path=proof, type='file', size=12))) + '\n'
        config = {'BACKUP_INCREMENTAL': 'yes', 'BACKUP_SYSTEM': 'local'}
        user = {'BACKUPS_INCREMENTAL': 'yes'}
        native_staging = []
        queue = self.service.hestia / 'data/queue/backup.pipe'
        queue.parent.mkdir(parents=True)
        native_bin = self.service.hestia / 'bin'
        queue.write_text(
            f'{native_bin}/v-backup-user-restic clienttwo yes >> /tmp/other.log 2>&1\n'
            f"{native_bin}/v-restore-user-restic 'clientone' '{snapshot}' '*' >> /tmp/restore.log 2>&1\n")

        def cli(command, *args):
            if command == 'v-list-sys-config':
                return {'config': config}
            if command == 'v-list-user' and args == ('clientone',):
                return {'clientone': user}
            if command == 'v-list-user-backup-restic' and args == ('clientone', snapshot):
                return {'snapshot': {'WEB': 'site.example', 'DNS': '', 'MAIL': '',
                                     'DB': '', 'CRON': '1', 'UDIR': ''}}
            raise AssertionError((command, args))

        def run(*args, **kwargs):
            self.commands.append(args)
            if kwargs:
                self.assertEqual(args[0], 'v-delete-user-backup-restic')
                folder = Path(kwargs['env']['BACKUP_TEMP'])
                self.assertTrue(folder.is_dir())
                (folder / 'tmp.native').write_text('test staging')
                native_staging.append(folder)
            if args == ('v-list-user-backups-restic', 'clientone', 'json'):
                return data
            if args == ('v-list-user-files-restic', 'clientone', snapshot, root_path):
                return files
            return ''

        with (mock.patch.object(self.service, '_json_cli', side_effect=cli),
              mock.patch.object(self.service, 'runner', side_effect=run)):
            result = self.request('resellerone', 'resource-list', customer='clientone',
                                  kind='backup-incremental')
            self.assertEqual(result['snapshots'][0]['id'], snapshot)
            self.assertEqual(result['native_queue'], {'backup': False, 'restore': True})
            queue.write_text(f'{native_bin}/v-backup-user-restic clientone yes >> /tmp/backup.log 2>&1\n')
            result = self.request('resellerone', 'resource-list', customer='clientone',
                                  kind='backup-incremental')
            self.assertEqual(result['native_queue'], {'backup': True, 'restore': False})
            def unavailable(*args, **kwargs):
                if args[0] == 'v-list-user-backups-restic':
                    raise reseller.Refused('Hestia refused the operation.')
                return run(*args, **kwargs)
            with mock.patch.object(self.service, 'runner', side_effect=unavailable):
                unavailable_result = self.request('resellerone', 'resource-list',
                                                  customer='clientone', kind='backup-incremental')
            self.assertTrue(unavailable_result['snapshot_error'])
            self.assertTrue(unavailable_result['native_queue']['backup'])
            with self.assertRaises(reseller.Refused):
                self.request('resellertwo', 'resource-list', customer='clientone',
                             kind='backup-incremental')
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer='clientone',
                             kind='backup-incremental', operation='delete',
                             snapshot='b' * 64, confirm='b' * 64)
            self.request('resellerone', 'resource-change', customer='clientone',
                         kind='backup-incremental', operation='create')
            detail = self.request('resellerone', 'resource-list', customer='clientone',
                                  kind='backup-incremental-detail', snapshot=snapshot)
            self.assertEqual(detail['components']['web'], ['site.example'])
            listing = self.request('resellerone', 'resource-list', customer='clientone',
                                   kind='backup-incremental-files', snapshot=snapshot)
            self.assertEqual([item['path'] for item in listing['nodes']], [proof])
            with self.assertRaises(reseller.Refused):
                self.request('resellertwo', 'resource-list', customer='clientone',
                             kind='backup-incremental-files', snapshot=snapshot)
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-list', customer='clientone',
                             kind='backup-incremental-files', snapshot=snapshot,
                             folder=root_path + '/../clienttwo')
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer='clientone',
                             kind='backup-incremental', operation='restore-file',
                             snapshot=snapshot, path=root_path + '/missing.txt',
                             confirm=root_path + '/missing.txt')
            self.request('resellerone', 'resource-change', customer='clientone',
                         kind='backup-incremental', operation='restore-file',
                         snapshot=snapshot, path=proof, confirm=proof)
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer='clientone',
                             kind='backup-incremental', operation='restore-item', snapshot=snapshot,
                             component='web', object='foreign.example', confirm='web:foreign.example')
            self.request('resellerone', 'resource-change', customer='clientone',
                         kind='backup-incremental', operation='restore-item', snapshot=snapshot,
                         component='web', object='site.example', confirm='web:site.example')
            self.request('resellerone', 'resource-change', customer='clientone',
                         kind='backup-incremental', operation='restore', snapshot=snapshot,
                         confirm=snapshot)
            self.request('resellerone', 'resource-change', customer='clientone',
                         kind='backup-incremental', operation='delete',
                         snapshot=snapshot, confirm=snapshot)
            self.assertIn(('v-schedule-user-backup-restic', 'clientone'), self.commands)
            self.assertIn(('v-schedule-user-restore-restic', 'clientone', snapshot,
                           'web', 'site.example'), self.commands)
            self.assertIn(('v-schedule-user-restore-restic', 'clientone', snapshot), self.commands)
            self.assertIn(('v-schedule-user-restore-restic', 'clientone', snapshot,
                           'file', proof), self.commands)
            self.assertIn(('v-delete-user-backup-restic', 'clientone', snapshot), self.commands)
            self.assertEqual(len(native_staging), 1)
            self.assertFalse(native_staging[0].exists())
            config['BACKUP_INCREMENTAL'] = 'no'
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer='clientone',
                             kind='backup-incremental', operation='create')
            config['BACKUP_INCREMENTAL'] = 'yes'
            user['BACKUPS_INCREMENTAL'] = 'no'
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer='clientone',
                             kind='backup-incremental', operation='create')

    def test_phpmyadmin_sso_signs_only_owned_mysql_database(self):
        import hashlib
        import hmac
        config = self.service.hestia / 'conf/hestia.conf'
        config.parent.mkdir(parents=True)
        config.write_text("PHPMYADMIN_KEY='example-test-key'\n", encoding='utf-8')
        sso = Path(self.temporary.name) / 'hestia-sso.php'
        sso.write_text('function sso_expected_token() { hash_hmac(', encoding='utf-8')
        request = dict(customer='clientone', database='clientone_site',
                       client_ip='198.51.100.10')
        with (mock.patch.object(reseller, 'PMA_SSO', sso),
              mock.patch.object(self.service, '_resource',
                                return_value={'clientone_site': {'TYPE': 'mysql',
                                                                 'HOST': 'localhost',
                                                                 'SUSPENDED': 'no'}})):
            with self.assertRaisesRegex(reseller.Refused, 'does not belong'):
                self.request('resellertwo', 'database-sso', **request)
            with self.assertRaisesRegex(reseller.Refused, 'Browser address'):
                self.request('resellerone', 'database-sso', **(request | {'client_ip': ''}))
            with mock.patch.object(reseller.time, 'time', return_value=12345):
                result = self.request('resellerone', 'database-sso', **request)
            expected = hmac.new(b'example-test-key',
                                b'\0'.join([b'clientone_site', b'clientone',
                                            b'198.51.100.10', b'12345', b'localhost']),
                                hashlib.sha256).hexdigest()
            self.assertEqual(result['hestia_token'], expected)
            self.assertNotIn('example-test-key', repr(result))
            self.accounts['clientone'][1]['SUSPENDED'] = 'yes'
            with self.assertRaisesRegex(reseller.Refused, 'Suspended customer'):
                self.request('resellerone', 'database-sso', **request)
            self.accounts['clientone'][1]['SUSPENDED'] = 'no'
            with mock.patch.object(self.service, '_resource',
                                   return_value={'clientone_site': {'TYPE': 'pgsql', 'HOST': 'localhost'}}):
                with self.assertRaisesRegex(reseller.Refused, 'unavailable'):
                    self.request('resellerone', 'database-sso', **request)
            config.write_text("PHPMYADMIN_KEY=''\n", encoding='utf-8')
            with self.assertRaisesRegex(reseller.Refused, 'disabled'):
                self.request('resellerone', 'database-sso', **request)
        self.assertEqual(self.commands, [])

    def test_statistics_engine_change_checks_native_choice_and_customer_owner(self):
        with (mock.patch.object(self.service, '_web_domain', return_value={'STATS': 'awstats'}),
              mock.patch.object(self.service, '_stats_options',
                                return_value=['awstats', 'webalizer'])):
            fields = dict(customer='clientone', kind='web', operation='stats-change',
                          domain='example.test')
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change',
                             **(fields | {'stats_system': 'unknown'}))
            with self.assertRaises(reseller.Refused):
                self.request('resellertwo', 'resource-change',
                             **(fields | {'stats_system': 'webalizer'}))
            self.assertEqual(self.commands, [])
            self.request('resellerone', 'resource-change',
                         **(fields | {'stats_system': 'webalizer'}))
        self.assertEqual(self.commands,
                         [('v-change-web-domain-stats', 'clientone', 'example.test', 'webalizer')])

    def test_dkim_selector_change_rejects_foreign_conflicting_and_invalid_requests(self):
        fields = dict(customer='clientone', kind='mail', domain='site.example')
        with mock.patch.object(self.service, '_mail_domain',
                               return_value={'DKIM': 'yes', 'DKIM_SELECTOR': 'mail',
                                             'SUSPENDED': 'yes'}):
            with self.assertRaisesRegex(reseller.Refused, 'Restore the MAIL domain'):
                self.request('resellerone', 'resource-change', **fields,
                             operation='dkim-selector-change', selector='new',
                             confirm='site.example')
        with mock.patch.object(self.service, '_mail_domain',
                               return_value={'DKIM': 'yes', 'DKIM_SELECTOR': 'mail'}):
            for actor, selector, confirm in (
                ('resellertwo', 'new', 'site.example'),
                ('resellerone', 'new', 'wrong'),
                ('resellerone', 'bad--selector', 'site.example'),
                ('resellerone', 'mail', 'site.example'),
            ):
                with self.subTest(actor=actor, selector=selector), self.assertRaises(reseller.Refused):
                    self.request(actor, 'resource-change', **fields,
                                 operation='dkim-selector-change', selector=selector,
                                 confirm=confirm)
            self.assertEqual(self.commands, [])
            with (mock.patch.object(self.service, 'services', return_value={'dns': True}),
                  mock.patch.object(self.service, '_resource',
                                    return_value={'site.example': {'SUSPENDED': 'yes'}})):
                with self.assertRaisesRegex(reseller.Refused, 'Restore the related DNS zone'):
                    self.request('resellerone', 'resource-change', **fields,
                                 operation='dkim-selector-change', selector='new',
                                 confirm='site.example')
            with (mock.patch.object(self.service, 'services', return_value={'dns': True}),
                  mock.patch.object(self.service, '_resource',
                                    return_value={'site.example': {}}),
                  mock.patch.object(self.service, '_json_cli',
                                    return_value={'1': {'RECORD': 'new._domainkey',
                                                        'TYPE': 'TXT'}})):
                with self.assertRaisesRegex(reseller.Refused, 'already has a DNS record'):
                    self.request('resellerone', 'resource-change', **fields,
                                 operation='dkim-selector-change', selector='new',
                                 confirm='site.example')
            self.assertEqual(self.commands, [])
            with mock.patch.object(self.service, '_dkim_selector_applied', return_value=True):
                self.request('resellerone', 'resource-change', **fields,
                             operation='dkim-selector-change', selector='new',
                             confirm='site.example')
        self.assertEqual(self.commands, [
            ('v-delete-mail-domain-dkim', 'clientone', 'site.example'),
            ('v-add-mail-domain-dkim', 'clientone', 'site.example', '', 'new'),
        ])

    def test_dkim_selector_failure_blocks_customer_until_owned_recovery(self):
        fields = dict(customer='clientone', kind='mail', domain='site.example',
                      operation='dkim-selector-change', selector='new', confirm='site.example')
        state = {'DKIM': 'yes', 'DKIM_SELECTOR': 'mail'}
        fail = {'value': True}
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-delete-mail-domain-dkim':
                state.update(DKIM='no', DKIM_SELECTOR='')
            if args == ('v-add-mail-domain-dkim', 'clientone', 'site.example', '', 'new'):
                if fail['value']:
                    raise reseller.Refused('native failure')
                state.update(DKIM='yes', DKIM_SELECTOR='new')
        self.service.runner = runner
        with (mock.patch.object(self.service, '_mail_domain', side_effect=lambda *args: state),
              mock.patch.object(self.service, '_dkim_selector_applied', return_value=True)):
            with self.assertRaisesRegex(reseller.Refused, 'needs recovery'):
                self.request('resellerone', 'resource-change', **fields)
            row = self.service.db.execute('SELECT * FROM mail_dkim_changes WHERE customer=?',
                                          ('clientone',)).fetchone()
            self.assertEqual((row['target'], row['status']), ('new', 'failed'))
            self.assertEqual(self.request('resellerone', 'inventory')['customers'][0]['status'],
                             'dkim_pending')
            with self.assertRaisesRegex(reseller.Refused, 'DKIM selector change needs recovery'):
                self.request('resellerone', 'resource-list', customer='clientone', kind='mail')
            with self.assertRaises(reseller.Refused):
                self.request('resellertwo', 'recover-dkim', customer='clientone',
                             confirm='site.example')
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'recover-dkim', customer='clientone',
                             confirm='wrong')
            original = self.accounts['clientone']
            self.accounts['clientone'] = ('replacement-client', original[1])
            with self.assertRaisesRegex(reseller.Refused, 'identity or reseller changed'):
                self.request('resellerone', 'recover-dkim', customer='clientone',
                             confirm='site.example')
            self.accounts['clientone'] = original
            fail['value'] = False
            self.request('resellerone', 'recover-dkim', customer='clientone',
                         confirm='site.example')
        self.assertEqual(state, {'DKIM': 'yes', 'DKIM_SELECTOR': 'new'})
        self.assertIsNone(self.service.db.execute('SELECT 1 FROM mail_dkim_changes').fetchone())
        self.assertEqual(self.commands, [
            ('v-delete-mail-domain-dkim', 'clientone', 'site.example'),
            ('v-add-mail-domain-dkim', 'clientone', 'site.example', '', 'new'),
            ('v-add-mail-domain-dkim', 'clientone', 'site.example', '', 'new'),
        ])

    def test_dkim_recovery_does_not_remove_changed_target_dns_record(self):
        row = dict(customer='clientone', identity='client-1', domain='site.example',
                   source='mail', target='new', local_dns=1)
        with (mock.patch.object(self.service, '_mail_domain',
                                return_value={'DKIM': 'yes', 'DKIM_SELECTOR': 'new'}),
              mock.patch.object(self.service, '_resource',
                                return_value={'site.example': {}}),
              mock.patch.object(self.service, '_json_cli',
                                return_value={'7': {'RECORD': 'new._domainkey',
                                                    'TYPE': 'TXT', 'VALUE': 'p=changed'}}),
              mock.patch.object(self.service, '_dkim_selector_applied', return_value=False)):
            with self.assertRaisesRegex(reseller.Refused, 'administrator review'):
                self.service._apply_dkim_change(row)
        self.assertEqual(self.commands, [])

    def test_fastcgi_cache_requires_native_mode_policy_and_owned_domain(self):
        fields = dict(customer='clientone', kind='web', domain='example.test')
        with (mock.patch.object(self.service, '_web_domain', return_value={'FASTCGI_CACHE': 'no'}),
              mock.patch.object(self.service, '_fastcgi_available', return_value=False)):
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change',
                             **(fields | {'operation': 'fastcgi-enable', 'fastcgi_duration': '10m'}))
        with (mock.patch.object(self.service, '_web_domain', return_value={'FASTCGI_CACHE': 'no'}),
              mock.patch.object(self.service, '_fastcgi_available', return_value=True)):
            for duration in ('0m', '1x', '366d', '10m; touch /tmp/x'):
                with self.subTest(duration=duration), self.assertRaises(reseller.Refused):
                    self.request('resellerone', 'resource-change',
                                 **(fields | {'operation': 'fastcgi-enable',
                                            'fastcgi_duration': duration}))
            with self.assertRaises(reseller.Refused):
                self.request('resellertwo', 'resource-change',
                             **(fields | {'operation': 'fastcgi-enable',
                                        'fastcgi_duration': '10m'}))
            self.assertEqual(self.commands, [])
            self.request('resellerone', 'resource-change',
                         **(fields | {'operation': 'fastcgi-enable', 'fastcgi_duration': '10m'}))
        self.assertEqual(self.commands,
                         [('v-add-fastcgi-cache', 'clientone', 'example.test', '10m', 'yes')])

    def test_transfer_discards_finished_job_history_without_touching_customer_files(self):
        now = int(time.time())
        for job_id, status in (('a' * 32, 'done'), ('b' * 32, 'failed')):
            self.service.db.execute('INSERT INTO archive_jobs (id,reseller,customer,identity,action,path,destination,status,message,pid,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                                    (job_id, 'resellerone', 'clientone', 'client-1',
                                     'fs-archive-create', 'data', 'data.zip', status, '', None, now, now))
        self.request('admin', 'update-reseller', reseller='resellertwo',
                     allowed_packages=['basic', 'premium'], max_users=2)
        self.request('admin', 'transfer-customer', customer='clientone',
                     reseller='resellerone', destination='resellertwo')
        self.assertEqual(self.service.db.execute(
            'SELECT COUNT(*) FROM archive_jobs WHERE customer=?', ('clientone',)).fetchone()[0], 0)

    def test_old_file_manager_api_is_retired(self):
        for action in ('fs-list', 'fs-read', 'fs-write', 'fs-upload', 'fs-upload-chunk',
                       'fs-archive-create', 'fs-archive-jobs', 'fs-download-selected'):
            with self.subTest(action=action), self.assertRaisesRegex(reseller.Refused, 'retired'):
                self.request('resellerone', action, customer='clientone')

    def test_transfer_keeps_old_owner_if_staging_needs_review(self):
        now = int(time.time())
        self.service.db.execute('INSERT INTO archive_jobs (id,reseller,customer,identity,action,path,destination,status,message,pid,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                                ('c' * 32, 'resellerone', 'clientone', 'client-1',
                                 'fs-archive-extract', 'data.zip', 'data', 'failed',
                                 'File job stopped; staging needs administrator review.', None, now, now))
        self.request('admin', 'update-reseller', reseller='resellertwo',
                     allowed_packages=['basic', 'premium'], max_users=2)
        with self.assertRaisesRegex(reseller.Refused, 'administrator review'):
            self.request('admin', 'transfer-customer', customer='clientone',
                         reseller='resellerone', destination='resellertwo')
        self.assertEqual(self.service.db.execute(
            'SELECT reseller FROM customers WHERE username=?', ('clientone',)).fetchone()[0], 'resellerone')
        self.assertEqual(self.service.db.execute(
            'SELECT COUNT(*) FROM archive_jobs WHERE customer=?', ('clientone',)).fetchone()[0], 1)

    def test_transfer_waits_for_customer_native_backup_queue(self):
        queue = self.service.hestia / 'data/queue/backup.pipe'
        queue.parent.mkdir(parents=True)
        native_bin = (self.service.hestia / 'bin').as_posix()
        self.request('admin', 'update-reseller', reseller='resellertwo',
                     allowed_packages=['basic', 'premium'], max_users=2)
        for line in (
            f"nice -n 19 ionice -c 3 {native_bin}/v-restore-user clientone "
            "archive.tar '' '' '' '' '' '' yes >> /tmp/restore.log 2>&1\n",
            f"{native_bin}/v-restore-web-domain-restic 'clientone' "
            f"'{'a' * 64}' 'site.example' 'yes' >> /tmp/restore.log 2>&1\n",
            f"{native_bin}/v-download-backup clientone archive.tar 2>&1\n",
        ):
            with self.subTest(line=line):
                queue.write_text(line)
                with self.assertRaisesRegex(reseller.Refused, 'queued Hestia backup'):
                    self.request('admin', 'transfer-customer', customer='clientone',
                                 reseller='resellerone', destination='resellertwo')
                owner = self.service.db.execute(
                    'SELECT reseller FROM customers WHERE username=?', ('clientone',)).fetchone()[0]
                self.assertEqual(owner, 'resellerone')
        queue.write_text(f'{native_bin}/v-backup-user clienttwo yes >> /tmp/backup.log 2>&1\n')
        self.request('admin', 'transfer-customer', customer='clientone',
                     reseller='resellerone', destination='resellertwo')
        self.assertEqual(self.service.db.execute(
            'SELECT reseller FROM customers WHERE username=?', ('clientone',)).fetchone()[0],
            'resellertwo')

    def test_delete_waits_for_customer_native_backup_queue(self):
        queue = self.service.hestia / 'data/queue/backup.pipe'
        queue.parent.mkdir(parents=True)
        native_bin = (self.service.hestia / 'bin').as_posix()
        for line in (
            f'{native_bin}/v-backup-user clientone yes >> /tmp/backup.log 2>&1\n',
            f"{native_bin}/v-restore-user 'clientone' archive.tar '' '' '' '' '' '' yes "
            '>> /tmp/restore.log 2>&1\n',
        ):
            with self.subTest(line=line):
                queue.write_text(line)
                with self.assertRaisesRegex(reseller.Refused, 'queued Hestia backup'):
                    self.request('resellerone', 'delete-customer', customer='clientone',
                                 confirm='clientone')
                self.assertIsNone(self.service._pending('clientone'))
                self.assertEqual(self.commands, [])
        queue.write_text(f'{native_bin}/v-backup-user clienttwo yes >> /tmp/backup.log 2>&1\n')
        self.request('resellerone', 'delete-customer', customer='clientone',
                     confirm='clientone')
        self.assertIn(('v-delete-user', 'clientone'), self.commands)
        self.assertIsNone(self.service._pending('clientone'))
        self.assertIsNone(self.service.db.execute(
            'SELECT 1 FROM customers WHERE username=?', ('clientone',)).fetchone())

    def test_foreign_delete_does_not_create_customer_lock(self):
        with self.assertRaises(reseller.Refused):
            self.request('resellertwo', 'delete-customer', customer='clientone',
                         confirm='clientone')
        self.assertFalse((self.service.state / 'customer-change-clientone.lock').exists())

    def test_foreign_backup_change_does_not_create_customer_lock(self):
        with self.assertRaises(reseller.Refused):
            self.request('resellertwo', 'resource-change', customer='clientone',
                         kind='backup', operation='create')
        self.assertFalse((self.service.state / 'customer-change-clientone.lock').exists())

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'Customer change locks require root on Linux')
    def test_customer_backup_lock_blocks_concurrent_transfer(self):
        other = reseller.Service(hestia=self.service.hestia, state=self.service.state,
                                 runner=self.service.runner, identity=self.service.identity)
        other.connect()
        self.addCleanup(other.db.close)
        with self.service._customer_change_lock('clientone'):
            with self.assertRaisesRegex(reseller.Refused, 'still running'):
                other.dispatch(dict(actor='admin', action='transfer-customer',
                                    customer='clientone', reseller='resellerone',
                                    destination='resellertwo'))
        owner = self.service.db.execute(
            'SELECT reseller FROM customers WHERE username=?', ('clientone',)).fetchone()[0]
        self.assertEqual(owner, 'resellerone')

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'Customer change locks require root on Linux')
    def test_customer_backup_lock_blocks_concurrent_delete(self):
        other = reseller.Service(hestia=self.service.hestia, state=self.service.state,
                                 runner=self.service.runner, identity=self.service.identity)
        other.connect()
        self.addCleanup(other.db.close)
        with self.service._customer_change_lock('clientone'):
            with self.assertRaisesRegex(reseller.Refused, 'still running'):
                other.dispatch(dict(actor='resellerone', action='delete-customer',
                                    customer='clientone', confirm='clientone'))
        self.assertIsNone(self.service._pending('clientone'))

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'Customer change locks require root on Linux')
    def test_customer_change_lock_blocks_other_owner_mutations(self):
        other = reseller.Service(hestia=self.service.hestia, state=self.service.state,
                                 runner=self.service.runner, identity=self.service.identity)
        other.connect()
        self.addCleanup(other.db.close)
        with self.service._customer_change_lock('clientone'):
            for action, fields in (
                ('account-change', {'operation': 'name', 'name': 'Changed'}),
                ('resource-change', {'kind': 'web', 'operation': 'suspend',
                                     'domain': 'site.example'}),
                ('cron-add', {'minute': '*', 'hour': '*', 'day': '*', 'month': '*',
                              'weekday': '*', 'command': '/usr/bin/true'}),
                ('file-manager-open', {}),
                ('terminal-status', {}),
                ('terminal-open', {}),
                ('terminal-read', {'terminal_id': 'a' * 32, 'cursor': 0}),
                ('terminal-write', {'terminal_id': 'a' * 32, 'data': 'whoami\n'}),
                ('terminal-resize', {'terminal_id': 'a' * 32, 'rows': 24, 'cols': 80}),
                ('terminal-close', {'terminal_id': 'a' * 32}),
            ):
                with self.subTest(action=action), self.assertRaisesRegex(reseller.Refused,
                                                                          'still running'):
                    other.dispatch(dict(actor='resellerone', action=action,
                                        customer='clientone', **fields))
        self.assertEqual(self.commands, [])

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'File Manager request locks require root on Linux')
    def test_file_manager_request_blocks_customer_reassignment_and_deletion(self):
        gate = reseller.FILEGATOR_TMP / '.requests.lock'
        with gate.open('rb') as handle:
            reseller.fcntl.flock(handle, reseller.fcntl.LOCK_SH)
            for actor, action, fields in (
                ('admin', 'transfer-customer',
                 {'reseller': 'resellerone', 'destination': 'resellertwo'}),
                ('resellerone', 'delete-customer', {'confirm': 'clientone'}),
                ('resellerone', 'suspend', {}),
                ('resellerone', 'change-package', {'package': 'basic'}),
            ):
                with self.subTest(action=action), self.assertRaisesRegex(
                        reseller.Refused, 'File Manager request is still running'):
                    self.request(actor, action, customer='clientone', **fields)
        self.assertEqual(self.commands, [])
        self.assertEqual(self.service.db.execute(
            'SELECT reseller FROM customers WHERE username=?',
            ('clientone',)).fetchone()[0], 'resellerone')

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'Customer change locks require root on Linux')
    def test_foreign_mutation_does_not_create_customer_lock(self):
        with self.assertRaises(reseller.Refused):
            self.request('resellertwo', 'account-change', customer='clientone',
                         operation='name', name='Changed')
        self.assertFalse((self.service.state / 'customer-change-clientone.lock').exists())

    def test_unapproved_package_is_refused_before_hestia_command(self):
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'change-package', customer='clientone', package='premium')
        self.assertEqual(self.commands, [])

    def test_database_export_job_checks_customer_and_download_state(self):
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-databases':
                return json.dumps({'clientone_site': {'TYPE': 'mysql', 'SUSPENDED': 'yes'}})
            return ''
        self.service.runner = runner
        request = dict(actor='resellerone', action='database-export-start',
                       customer='clienttwo', database='clientone_site')
        with self.assertRaises(reseller.Refused):
            self.service.dispatch(request)
        self.assertEqual(self.commands, [])
        request['customer'] = 'clientone'
        process = mock.Mock()
        process.stdout = io.BytesIO(b'READY\n')
        with mock.patch.object(reseller.subprocess, 'Popen', return_value=process), \
             mock.patch.object(reseller.select, 'select', return_value=([process.stdout], [], [])), \
             mock.patch.object(self.service, '_require_database_mount_namespace'), \
             mock.patch.object(self.service, '_database_backup_location', return_value=Path(self.temporary.name)):
            started = self.service.dispatch(request)
        job_id = started['job_id']
        self.assertEqual(len(job_id), 32)
        self.assertEqual(self.request('resellerone', 'database-exports', customer='clientone')['jobs'][0]['status'],
                         'queued')
        with self.assertRaises(reseller.Refused):
            self.request('resellertwo', 'database-exports', customer='clientone')
        with self.assertRaisesRegex(reseller.Refused, 'unavailable'):
            self.service.database_download(dict(actor='resellerone', action='database-download',
                                                customer='clientone', job_id=job_id))
        with self.assertRaisesRegex(reseller.Refused, 'database export'):
            self.request('resellerone', 'delete-customer', customer='clientone', confirm='clientone')
        with self.assertRaisesRegex(reseller.Refused, 'database export'):
            self.request('admin', 'transfer-customer', customer='clientone', reseller='resellerone',
                         destination='resellertwo')
        self.assertFalse(any(command[0] == 'v-dump-database' for command in self.commands))

    @unittest.skipIf(os.name == 'posix' and os.geteuid() != 0, 'Root export storage required')
    def test_customer_transfer_removes_finished_database_exports(self):
        job_id = 'e' * 32
        now = int(time.time())
        self.service.db.execute('INSERT INTO database_export_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                                (job_id, 'resellerone', 'clientone', 'client-1', 'clientone_site',
                                 'mysql', 'done', '', None, now, now, ''))
        exported = self.service._database_export_path(job_id, '.sql.gz')
        exported.write_bytes(b'private database content')
        self.request('admin', 'update-reseller', reseller='resellertwo',
                     allowed_packages=['basic', 'premium'], max_users=2)
        self.request('admin', 'transfer-customer', customer='clientone',
                     reseller='resellerone', destination='resellertwo')
        self.assertFalse(exported.exists())
        self.assertFalse(self.service.db.execute('SELECT 1 FROM database_export_jobs WHERE customer=?',
                                                 ('clientone',)).fetchone())
        self.assertEqual(self.request('resellertwo', 'database-exports', customer='clientone')['jobs'], [])

    def test_reseller_suspension_and_account_replacement_revoke_access(self):
        self.accounts['resellerone'][1]['SUSPENDED'] = 'yes'
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'inventory')
        self.accounts['resellerone'][1]['SUSPENDED'] = 'no'
        self.accounts['resellerone'] = ('new-reseller-identity', {'ROLE': 'user', 'SUSPENDED': 'no'})
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'inventory')

    def test_customer_replacement_revokes_mutation(self):
        self.accounts['clientone'] = ('new-client-identity', {'ROLE': 'user', 'PACKAGE': 'basic'})
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'suspend', customer='clientone')
        self.assertEqual(self.commands, [])

    def test_only_admin_can_detach_a_stale_customer_link_without_touching_native_account(self):
        request = dict(customer='clientone', confirm='clientone')
        with self.assertRaisesRegex(reseller.Refused, 'Administrator access'):
            self.request('resellerone', 'detach-stale-customer', **request)
        with self.assertRaisesRegex(reseller.Refused, 'still active'):
            self.request('admin', 'detach-stale-customer', **request)
        replacement = ('new-client-identity', {'ROLE': 'user', 'PACKAGE': 'basic'})
        self.accounts['clientone'] = replacement
        self.assertIn(dict(username='clientone', reseller='resellerone', status='replaced'),
                      self.request('admin', 'inventory')['stale_customers'])
        self.service.db.execute('INSERT INTO operations VALUES (?,?,?,?,?)',
                                ('clientone', 'delete-customer', 'resellerone', '{}', 0))
        with self.assertRaisesRegex(reseller.Refused, 'pending operations'):
            self.request('admin', 'detach-stale-customer', **request)
        self.service.db.execute('DELETE FROM operations WHERE username=?', ('clientone',))
        result = self.request('admin', 'detach-stale-customer', **request)
        self.assertTrue(result['native_account_retained'])
        self.assertEqual(self.accounts['clientone'], replacement)
        self.assertIsNone(self.service.db.execute('SELECT 1 FROM customers WHERE username=?',
                                                  ('clientone',)).fetchone())
        self.assertEqual(self.commands, [])

    def test_missing_customer_link_can_be_detached_but_partial_native_account_cannot(self):
        del self.accounts['clientone']
        request = dict(customer='clientone', confirm='clientone')
        with mock.patch.object(self.service, '_native_present', return_value=True):
            self.assertIn(dict(username='clientone', reseller='resellerone', status='needs_review'),
                          self.request('admin', 'inventory')['stale_customers'])
            with self.assertRaisesRegex(reseller.Refused, 'review'):
                self.request('admin', 'detach-stale-customer', **request)
        with mock.patch.object(self.service, '_native_present', return_value=False):
            self.assertIn(dict(username='clientone', reseller='resellerone', status='missing'),
                          self.request('admin', 'inventory')['stale_customers'])
            self.request('admin', 'detach-stale-customer', **request)
        self.assertEqual(self.commands, [])

    def test_admin_only_reseller_settings(self):
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'update-reseller', reseller='resellerone',
                         allowed_packages=['premium'], max_users=10)
        self.request('admin', 'update-reseller', reseller='resellerone',
                     allowed_packages=['basic', 'premium'], max_users=2)
        row = self.service.db.execute('SELECT allowed_packages,max_users FROM resellers WHERE username=?',
                                      ('resellerone',)).fetchone()
        self.assertEqual(json.loads(row['allowed_packages']), ['basic', 'premium'])
        self.assertEqual(row['max_users'], 2)

    def test_creation_reservation_survives_post_hestia_failure_and_can_be_linked(self):
        self.request('admin', 'update-reseller', reseller='resellerone',
                     allowed_packages=['basic'], max_users=2)
        def created_then_failed(username, password, email, package, name):
            self.accounts[username] = ('client-created-id',
                                       {'ROLE': 'user', 'CONTACT': email, 'PACKAGE': package,
                                        'NAME': name, 'SUSPENDED': 'no'})
            raise RuntimeError('simulated process failure after Hestia creation')
        self.service._new_user = created_then_failed
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'create-customer', customer='newclient',
                         password='long-password-123', email='newclient@example.com',
                         package='basic', name='New Client')
        self.assertIsNotNone(self.service._pending('newclient'))
        self.assertEqual(self.request('admin', 'inventory')['pending_operations'][0]['native'], 'matching')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'create-customer', customer='secondclient',
                         password='long-password-123', email='second@example.com',
                         package='basic', name='Second Client')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'recover-creation', username='newclient',
                         resolution='link', confirm='newclient')
        with self.assertRaises(reseller.Refused):
            self.request('admin', 'recover-creation', username='newclient',
                         resolution='link', confirm='newclient')
        self.service.db.execute('UPDATE operations SET created_at=? WHERE username=?',
                                (int(time.time()) - 300, 'newclient'))
        self.request('admin', 'recover-creation', username='newclient',
                     resolution='link', confirm='newclient')
        self.assertIsNone(self.service._pending('newclient'))
        self.assertEqual(self.service.customer('newclient', 'resellerone')['CONTACT'],
                         'newclient@example.com')

    def test_missing_native_creation_can_be_cleared_after_wait(self):
        self.request('admin', 'update-reseller', reseller='resellerone',
                     allowed_packages=['basic'], max_users=2)
        self.service._new_user = lambda *args: (_ for _ in ()).throw(RuntimeError('Hestia failed'))
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'create-customer', customer='failedclient',
                         password='long-password-123', email='failed@example.com',
                         package='basic', name='Failed Client')
        with mock.patch.object(reseller.pwd, 'getpwnam', side_effect=KeyError):
            with self.assertRaises(reseller.Refused):
                self.request('admin', 'recover-creation', username='failedclient',
                             resolution='clear', confirm='failedclient')
            self.service.db.execute('UPDATE operations SET created_at=? WHERE username=?',
                                    (int(time.time()) - 300, 'failedclient'))
            self.request('admin', 'recover-creation', username='failedclient',
                         resolution='clear', confirm='failedclient')
        self.assertIsNone(self.service._pending('failedclient'))

    def test_deletion_reservation_survives_post_hestia_failure(self):
        def deleted_then_failed(*args):
            self.commands.append(args)
            self.accounts.pop('clientone')
            raise RuntimeError('simulated process failure after Hestia deletion')
        self.service.runner = deleted_then_failed
        native_getpwnam = reseller.pwd.getpwnam
        def absent_customer(username):
            if username == 'hestiaweb':
                return native_getpwnam(username)
            raise KeyError(username)
        with self.assertRaises(reseller.Refused), mock.patch.object(
                reseller.pwd, 'getpwnam', side_effect=absent_customer):
            self.request('resellerone', 'delete-customer', customer='clientone', confirm='clientone')
        self.assertEqual(self.commands, [('v-delete-user', 'clientone')])
        self.assertEqual(self.service._pending('clientone')['kind'], 'delete-customer')
        with mock.patch.object(reseller.pwd, 'getpwnam', side_effect=KeyError):
            self.assertEqual(self.request('resellerone', 'inventory')['customers'][0]['status'], 'deletion_pending')
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'change-package', customer='clientone', package='basic')
            with self.assertRaises(reseller.Refused):
                self.request('admin', 'recover-deletion', username='clientone',
                             resolution='finish', confirm='clientone')
            self.service.db.execute('UPDATE operations SET created_at=? WHERE username=?',
                                    (int(time.time()) - 300, 'clientone'))
            self.request('admin', 'recover-deletion', username='clientone',
                         resolution='finish', confirm='clientone')
        self.assertIsNone(self.service._pending('clientone'))
        self.assertIsNone(self.service.db.execute('SELECT 1 FROM customers WHERE username=?', ('clientone',)).fetchone())

    def test_failed_native_deletion_can_be_cancelled_only_for_same_identity(self):
        self.service.runner = lambda *args: (_ for _ in ()).throw(RuntimeError('Hestia failed'))
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'delete-customer', customer='clientone', confirm='clientone')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'suspend', customer='clientone')
        self.service.db.execute('UPDATE operations SET created_at=? WHERE username=?',
                                (int(time.time()) - 300, 'clientone'))
        self.accounts['clientone'] = ('replacement-id', {'ROLE': 'user', 'PACKAGE': 'basic'})
        with self.assertRaises(reseller.Refused):
            self.request('admin', 'recover-deletion', username='clientone',
                         resolution='cancel', confirm='clientone')
        self.accounts['clientone'] = ('client-1', {'ROLE': 'user', 'PACKAGE': 'basic'})
        self.request('admin', 'recover-deletion', username='clientone',
                     resolution='cancel', confirm='clientone')
        self.assertIsNone(self.service._pending('clientone'))
        self.assertIsNotNone(self.service.db.execute('SELECT 1 FROM customers WHERE username=?', ('clientone',)).fetchone())

    def test_menu_status_uses_current_role_without_listing_customers(self):
        self.assertEqual(self.request('admin', 'status'), {'role': 'admin'})
        self.assertEqual(self.request('resellerone', 'status'), {'role': 'reseller'})
        self.assertEqual(self.commands, [])

    def test_cron_is_limited_to_owned_customer(self):
        schedule = dict(minute='*/5', hour='*', day='*', month='*', weekday='*', command='/usr/bin/true')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'cron-add', customer='clienttwo', **schedule)
        self.assertEqual(self.commands, [])
        self.request('resellerone', 'cron-add', customer='clientone', **schedule)
        self.assertEqual(self.commands, [
            ('v-add-cron-job', 'clientone', '*/5', '*', '*', '*', '*', '/usr/bin/true')])

    def test_cron_notifications_follow_native_user_state_and_ownership(self):
        reports = {'value': 'no'}
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user':
                return json.dumps({'clientone': {'CRON_REPORTS': reports['value']}})
            if args[0] == 'v-list-cron-jobs':
                return json.dumps({'1': {'CMD': '/usr/bin/true'}})
            return ''
        self.service.runner = runner
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'cron-notifications-enable', customer='clienttwo')
        self.assertEqual(self.commands, [])
        result = self.request('resellerone', 'cron-list', customer='clientone')
        self.assertFalse(result['notifications_enabled'])
        self.request('resellerone', 'cron-notifications-enable', customer='clientone')
        self.assertIn(('v-add-cron-reports', 'clientone'), self.commands)
        reports['value'] = 'yes'
        self.request('resellerone', 'cron-notifications-enable', customer='clientone')
        self.assertEqual(self.commands.count(('v-add-cron-reports', 'clientone')), 1)
        self.request('resellerone', 'cron-notifications-disable', customer='clientone')
        self.assertIn(('v-delete-cron-reports', 'clientone'), self.commands)
        reports['value'] = 'unexpected'
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'cron-notifications-disable', customer='clientone')

    def test_cron_list_preserves_native_command_backslashes(self):
        cron_dir = self.service.hestia / 'data/users/clientone'
        cron_dir.mkdir(parents=True)
        (cron_dir / 'cron.conf').write_text(
            "JOB='1' MIN='*' HOUR='*' DAY='*' MONTH='*' WDAY='*' "
            "CMD='printf %quote%\\n%quote% > proof' SUSPENDED='no' "
            "TIME='12:00:00' DATE='2026-01-01'\n")
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user':
                return json.dumps({'clientone': {'CRON_REPORTS': 'yes'}})
            if args[0] == 'v-list-cron-jobs':
                return json.dumps({'1': {'CMD': "printf 'n' > proof", 'SUSPENDED': 'no'}})
            return ''
        self.service.runner = runner
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'cron-list', customer='clienttwo')
        self.assertEqual(self.commands, [])
        result = self.request('resellerone', 'cron-list', customer='clientone')
        self.assertEqual(result['jobs']['1']['CMD'], "printf '\\n' > proof")

    def test_cron_list_filters_native_fields_and_rejects_malformed_rows(self):
        jobs = {'1': {'MIN': '*', 'HOUR': '*', 'DAY': '*', 'MONTH': '*',
                      'WDAY': '*', 'CMD': '/usr/bin/true', 'SUSPENDED': 'no',
                      'PRIVATE': 'must not reach the panel'}}

        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user':
                return json.dumps({'clientone': {'CRON_REPORTS': 'no'}})
            if args[0] == 'v-list-cron-jobs':
                return json.dumps(jobs)
            return ''

        self.service.runner = runner
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'cron-list', customer='clienttwo')
        self.assertEqual(self.commands, [])
        result = self.request('resellerone', 'cron-list', customer='clientone')
        self.assertEqual(result['jobs']['1']['CMD'], '/usr/bin/true')
        self.assertNotIn('PRIVATE', result['jobs']['1'])
        for invalid in ({'all': {'CMD': '/usr/bin/true'}},
                        {'1': []}, {'1': {'CMD': ['not a string']}},
                        {'1': {'CMD': 'x' * 8193}}):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(
                    reseller.Refused, 'Unexpected Hestia cron response'):
                jobs.clear()
                jobs.update(invalid)
                self.request('resellerone', 'cron-list', customer='clientone')

    def test_customer_panel_preferences_use_hestia_options(self):
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user':
                return json.dumps({'clientone': {'LANGUAGE': 'en', 'THEME': 'default',
                                                 'PREF_UI_SORT': 'date'}})
            if args[0] == 'v-list-sys-languages':
                return json.dumps(['en', 'el'])
            if args[0] == 'v-list-sys-themes':
                return json.dumps(['default', 'dark'])
            return ''
        self.service.runner = runner
        profile = self.request('resellerone', 'account-view', customer='clientone')
        self.assertEqual(profile['languages'], ['en', 'el'])
        self.assertEqual(profile['themes'], ['default', 'dark'])
        self.assertEqual(profile['profile']['PREF_UI_SORT'], 'date')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'account-change', customer='clientone',
                         operation='theme', theme='missing')
        self.request('resellerone', 'account-change', customer='clientone',
                     operation='language', language='el')
        self.request('resellerone', 'account-change', customer='clientone',
                     operation='theme', theme='dark')
        self.request('resellerone', 'account-change', customer='clientone',
                     operation='sort-order', sort_order='name')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'account-change', customer='clientone',
                         operation='sort-order', sort_order='unknown')
        with self.assertRaises(reseller.Refused):
            self.request('resellertwo', 'account-change', customer='clientone',
                         operation='sort-order', sort_order='date')
        self.assertIn(('v-change-user-language', 'clientone', 'el'), self.commands)
        self.assertIn(('v-change-user-theme', 'clientone', 'dark'), self.commands)
        self.assertIn(('v-change-user-sort-order', 'clientone', 'name'), self.commands)

    def test_customer_login_ip_allow_list_is_exact_and_owned(self):
        native = {'LOGIN_USE_IPLIST': 'no', 'LOGIN_ALLOW_IPS': ''}
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user':
                return json.dumps({'clientone': native})
            if args[0] in ('v-list-sys-languages', 'v-list-sys-themes'):
                return '[]'
            if args[0] == 'v-change-user-config-value':
                native[args[2]] = args[3]
            return ''
        self.service.runner = runner
        base = dict(customer='clientone', operation='login-ips', enabled='yes',
                    login_ips='203.0.113.10, 198.51.100.11')
        for change in ({'customer': 'clienttwo'}, {'login_ips': ''},
                       {'login_ips': '203.0.113.0/24'},
                       {'login_ips': '2001:db8::10'},
                       {'login_ips': '203.0.113.10,203.0.113.10'},
                       {'login_ips': "203.0.113.10';touch /tmp/foo"},
                       {'enabled': 'maybe'}):
            with self.subTest(change=change), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'account-change', **(base | change))
        self.assertEqual(self.commands, [])
        self.request('resellerone', 'account-change', **base)
        self.assertEqual(self.commands[-2:], [
            ('v-change-user-config-value', 'clientone', 'LOGIN_ALLOW_IPS',
             '203.0.113.10,198.51.100.11'),
            ('v-change-user-config-value', 'clientone', 'LOGIN_USE_IPLIST', 'yes')])
        profile = self.request('resellerone', 'account-view', customer='clientone')['profile']
        self.assertEqual(profile['LOGIN_USE_IPLIST'], 'yes')
        self.assertEqual(profile['LOGIN_ALLOW_IPS'], '203.0.113.10,198.51.100.11')
        self.request('resellerone', 'account-change', customer='clientone',
                     operation='login-ips', enabled='no', login_ips='')
        self.assertEqual(self.commands[-2:], [
            ('v-change-user-config-value', 'clientone', 'LOGIN_USE_IPLIST', 'no'),
            ('v-change-user-config-value', 'clientone', 'LOGIN_ALLOW_IPS', '')])

    def test_customer_twofa_setup_is_explicit_and_owned(self):
        native = {'TWOFA': '', 'QRCODE': ''}
        secret = 'A' * 32
        qrcode = 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4='
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user':
                return json.dumps({'clientone': native})
            if args[0] in ('v-list-sys-languages', 'v-list-sys-themes'):
                return '[]'
            if args[0] == 'v-add-user-2fa':
                native.update(TWOFA=secret, QRCODE=qrcode)
            if args[0] == 'v-delete-user-2fa':
                native.update(TWOFA='', QRCODE='')
            return ''
        self.service.runner = runner
        profile = self.request('resellerone', 'account-view', customer='clientone')
        self.assertFalse(profile['profile']['TWOFA_ENABLED'])
        self.assertNotIn(secret, json.dumps(profile))
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'account-change', customer='clienttwo',
                         operation='twofa-enable')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'account-change', customer='clientone',
                         operation='twofa-show')
        setup = self.request('resellerone', 'account-change', customer='clientone',
                             operation='twofa-enable')['twofa_setup']
        self.assertEqual(setup, {'secret': secret, 'qrcode': qrcode})
        profile = self.request('resellerone', 'account-view', customer='clientone')
        self.assertTrue(profile['profile']['TWOFA_ENABLED'])
        self.assertNotIn(secret, json.dumps(profile))
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'account-change', customer='clientone',
                         operation='twofa-disable', confirm='wrong')
        self.assertEqual(self.request('resellerone', 'account-change', customer='clientone',
                                      operation='twofa-show')['twofa_setup'], setup)
        self.request('resellerone', 'account-change', customer='clientone',
                     operation='twofa-disable', confirm='clientone')
        self.assertEqual(native['TWOFA'], '')

    def test_customer_api_keys_follow_hestia_policy_and_ownership(self):
        state = {'api_system': '1', 'keys': {}}
        key_id = 'K' * 20
        secret = 'S' * 40
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-sys-config':
                return json.dumps({'config': {'API_SYSTEM': state['api_system']}})
            if args[0] == 'v-list-apis':
                return json.dumps({'mail-accounts': {'ROLE': 'user'},
                                   'purge-nginx-cache': {'ROLE': 'user'},
                                   'billing': {'ROLE': 'admin'}})
            if args[0] == 'v-list-access-keys':
                return json.dumps(state['keys'])
            if args[0] == 'v-add-access-key':
                state['keys'][key_id] = dict(USER='clientone',
                                            PERMISSIONS=args[2].split(','),
                                            COMMENT=args[3], DATE='2026-01-01')
                return json.dumps(dict(ACCESS_KEY_ID=key_id, SECRET_ACCESS_KEY=secret,
                                       USER='clientone'))
            if args[0] == 'v-list-access-key':
                return json.dumps(dict(ACCESS_KEY_ID=key_id, SECRET_ACCESS_KEY=secret,
                                       USER='clientone'))
            if args[0] == 'v-delete-access-key':
                del state['keys'][args[1]]
            return ''
        self.service.runner = runner
        unavailable = self.request('resellerone', 'api-list', customer='clientone')
        self.assertFalse(unavailable['available'])
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'api-create', customer='clientone',
                         api_permissions=['mail-accounts'])
        state['api_system'] = '2'
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'api-list', customer='clienttwo')
        for selected in ([], ['billing'], ['mail-accounts', 'billing'],
                         ['mail-accounts', 'mail-accounts'], ['../admin']):
            with self.subTest(selected=selected), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'api-create', customer='clientone',
                             api_permissions=selected)
        self.assertEqual(state['keys'], {})
        created = self.request('resellerone', 'api-create', customer='clientone',
                               api_permissions=['mail-accounts'], api_comment='demo key')
        self.assertEqual(created['api_secret'], dict(id=key_id, secret=secret))
        listed = self.request('resellerone', 'api-list', customer='clientone')
        self.assertTrue(listed['available'])
        self.assertEqual(listed['keys'][key_id]['permissions'], ['mail-accounts'])
        self.assertNotIn(secret, json.dumps(listed))
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'api-show', customer='clientone', access_key='Z' * 20)
        self.assertEqual(self.request('resellerone', 'api-show', customer='clientone',
                                      access_key=key_id)['api_secret']['secret'], secret)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'api-delete', customer='clientone',
                         access_key=key_id, confirm='wrong')
        self.request('resellerone', 'api-delete', customer='clientone',
                     access_key=key_id, confirm=key_id)
        self.assertEqual(state['keys'], {})

    def test_customer_ssh_keys_require_ownership_and_exact_key_id(self):
        present = set()
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user-ssh-key':
                return ''.join(f'{key}\tSHA256:{"A" * 43}\n' for key in sorted(present))
            if args[0] == 'v-add-user-ssh-key':
                present.add(args[2].rsplit(' ', 1)[1])
            if args[0] == 'v-delete-user-ssh-key':
                present.remove(args[2])
            return ''
        self.service.runner = runner
        key = 'ssh-ed25519 ' + 'A' * 68 + ' demo-key'
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'ssh-add', customer='clienttwo', ssh_key=key)
        self.assertEqual(self.commands, [])
        self.request('resellerone', 'ssh-add', customer='clientone', ssh_key=key)
        self.assertEqual(self.request('resellerone', 'ssh-list', customer='clientone')['keys'][0]['id'], 'demo-key')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'ssh-delete', customer='clientone', key_id='other', confirm='other')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'ssh-delete', customer='clientone', key_id='demo-key', confirm='wrong')
        self.request('resellerone', 'ssh-delete', customer='clientone', key_id='demo-key', confirm='demo-key')
        self.assertEqual(present, set())

    def test_resource_reads_and_changes_recheck_customer_ownership(self):
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-web-domains':
                return json.dumps({'site.example': {'SUSPENDED': 'no', 'PRIVATE': 'must not leave backend'}})
            if args[0] == 'v-list-user-ips':
                return json.dumps({'192.0.2.10': {'STATUS': 'shared', 'NAT': '198.51.100.10'}})
            return ''
        self.service.runner = runner
        for action in ('resource-list', 'resource-change'):
            with self.subTest(action=action), self.assertRaises(reseller.Refused):
                self.request('resellerone', action, customer='clienttwo', kind='web',
                             operation='delete', domain='site.example', confirm='site.example')
        self.assertEqual(self.commands, [])
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                         operation='delete', domain='other.example', confirm='other.example')
        self.assertEqual(self.commands, [('v-list-web-domains', 'clientone', 'json')])
        self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                     operation='suspend', domain='site.example')
        self.assertEqual(self.commands[-1], ('v-suspend-web-domain', 'clientone', 'site.example'))
        public = self.request('resellerone', 'resource-list', customer='clientone', kind='web')['items']
        self.assertNotIn('PRIVATE', public['site.example'])

    def test_web_create_can_add_owned_dns_and_mail_with_public_nat_ip(self):
        config = self.service.hestia / 'conf/hestia.conf'
        config.parent.mkdir(parents=True)
        config.write_text("WEB_SYSTEM='nginx'\nDNS_SYSTEM='bind9'\nMAIL_SYSTEM='exim4'\n")
        web, dns, mail = {}, {}, {}

        def runner(*args):
            self.commands.append(args)
            command = args[0]
            if command == 'v-list-user-ips':
                return json.dumps({'192.0.2.10': {'STATUS': 'shared', 'NAT': '198.51.100.10'}})
            if command == 'v-list-web-domains':
                return json.dumps(web)
            if command == 'v-list-web-domain':
                return json.dumps({args[2]: web[args[2]]})
            if command == 'v-list-dns-domains':
                return json.dumps(dns)
            if command == 'v-list-mail-domains':
                return json.dumps(mail)
            if command == 'v-add-web-domain':
                web[args[2]] = {'IP': args[3] if len(args) > 3 else '192.0.2.10'}
            elif command == 'v-add-dns-domain':
                dns[args[2]] = {'IP': args[3]}
            elif command == 'v-add-mail-domain':
                mail[args[2]] = {}
            return ''

        self.service.runner = runner
        base = dict(customer='clientone', kind='web', operation='add', domain='site.example',
                    ip='192.0.2.10', create_dns='yes', create_mail='yes')
        with self.assertRaises(reseller.Refused):
            self.request('resellertwo', 'resource-change', **base)
        self.assertEqual(self.commands, [])
        with self.assertRaisesRegex(reseller.Refused, 'not assigned'):
            self.request('resellerone', 'resource-change', **(base | {'ip': '192.0.2.99'}))
        self.assertNotIn('site.example', web)
        self.accounts['clientone'][1]['DNS_DOMAINS'] = '0'
        limited = self.request('resellerone', 'resource-list', customer='clientone', kind='web')
        self.assertFalse(limited['dns_available'])
        with self.assertRaisesRegex(reseller.Refused, 'DNS domain limit'):
            self.request('resellerone', 'resource-change', **base)
        self.assertNotIn('site.example', web)
        self.accounts['clientone'][1]['DNS_DOMAINS'] = 'unlimited'
        self.request('resellerone', 'resource-change', **base)
        self.assertIn(('v-add-web-domain', 'clientone', 'site.example', '192.0.2.10'), self.commands)
        self.assertIn(('v-add-dns-domain', 'clientone', 'site.example', '198.51.100.10'), self.commands)
        self.assertIn(('v-add-mail-domain', 'clientone', 'site.example'), self.commands)
        automatic = base | {'domain': 'automatic.example', 'ip': ''}
        self.request('resellerone', 'resource-change', **automatic)
        self.assertIn(('v-add-web-domain', 'clientone', 'automatic.example', '192.0.2.10'),
                      self.commands)
        self.assertIn(('v-add-dns-domain', 'clientone', 'automatic.example', '198.51.100.10'),
                      self.commands)
        listing = self.request('resellerone', 'resource-list', customer='clientone', kind='web')
        self.assertEqual(listing['available_ips'],
                         [dict(ip='192.0.2.10', public='198.51.100.10')])
        self.assertTrue(listing['dns_available'] and listing['mail_available'])

    def test_automatic_web_dns_prefers_customer_dedicated_ip(self):
        config = self.service.hestia / 'conf/hestia.conf'
        config.parent.mkdir(parents=True)
        config.write_text("WEB_SYSTEM='nginx'\nDNS_SYSTEM='bind9'\n")
        web, dns = {}, {}

        def runner(*args):
            self.commands.append(args)
            command = args[0]
            if command == 'v-list-user-ips':
                return json.dumps({
                    '192.0.2.10': {'STATUS': 'shared', 'OWNER': 'admin',
                                   'NAT': '198.51.100.10'},
                    '192.0.2.20': {'STATUS': 'dedicated', 'OWNER': 'clientone',
                                   'NAT': '198.51.100.20'},
                })
            if command == 'v-list-web-domains':
                return json.dumps(web)
            if command == 'v-list-web-domain':
                return json.dumps({args[2]: web[args[2]]})
            if command == 'v-list-dns-domains':
                return json.dumps(dns)
            if command == 'v-add-web-domain':
                web[args[2]] = {'IP': args[3]}
            if command == 'v-add-dns-domain':
                dns[args[2]] = {'IP': args[3]}
            return ''

        self.service.runner = runner
        self.request('resellerone', 'resource-change', customer='clientone',
                     kind='web', operation='add', domain='dedicated.example',
                     create_dns='yes')
        self.assertIn(('v-add-web-domain', 'clientone', 'dedicated.example', '192.0.2.20'),
                      self.commands)
        self.assertIn(('v-add-dns-domain', 'clientone', 'dedicated.example', '198.51.100.20'),
                      self.commands)

    def test_web_create_reports_partial_dns_failure_without_adding_mail(self):
        config = self.service.hestia / 'conf/hestia.conf'
        config.parent.mkdir(parents=True)
        config.write_text("WEB_SYSTEM='nginx'\nDNS_SYSTEM='bind9'\nMAIL_SYSTEM='exim4'\n")
        web = {}

        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user-ips':
                return json.dumps({'192.0.2.10': {'STATUS': 'shared'}})
            if args[0] == 'v-list-dns-domains' or args[0] == 'v-list-mail-domains':
                return '{}'
            if args[0] == 'v-add-web-domain':
                web[args[2]] = {'IP': '192.0.2.10'}
            if args[0] == 'v-list-web-domains':
                return json.dumps(web)
            if args[0] == 'v-list-web-domain':
                return json.dumps({args[2]: web[args[2]]})
            if args[0] == 'v-add-dns-domain':
                raise reseller.Refused('simulated DNS failure')
            return ''

        self.service.runner = runner
        with self.assertRaisesRegex(reseller.Refused, 'WEB domain created, but DNS'):
            self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                         operation='add', domain='site.example', create_dns='yes', create_mail='yes')
        self.assertIn('site.example', web)
        self.assertFalse(any(args[0] == 'v-add-mail-domain' for args in self.commands))

    def test_dns_record_ttl_uses_owned_native_record(self):
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-dns-domains':
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-dns-records':
                return json.dumps({'7': {'RECORD': 'www', 'TYPE': 'A',
                                          'VALUE': '192.0.2.1', 'TTL': '14400'}})
            return ''

        self.service.runner = runner
        base = dict(customer='clientone', kind='dns-records', domain='site.example',
                    record='www', record_type='A', value='192.0.2.2', priority='0')
        rows = self.request('resellerone', 'resource-list', customer='clientone',
                            kind='dns-records', domain='site.example')['records']
        self.assertEqual(rows['7']['TTL'], '14400')
        for invalid in ('0', '0001', '100000000', '1;touch /tmp/bad', 5):
            with self.subTest(ttl=invalid), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', operation='change',
                             record_id='7', ttl=invalid, **base)
        before = len(self.commands)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', operation='change',
                         record_id='7', ttl='300', **(base | {'customer': 'clienttwo'}))
        self.assertEqual(len(self.commands), before)
        self.request('resellerone', 'resource-change', operation='add', ttl='300', **base)
        self.request('resellerone', 'resource-change', operation='change',
                     record_id='7', ttl='600', **base)
        self.assertIn(('v-add-dns-record', 'clientone', 'site.example', 'www', 'A',
                       '192.0.2.2', '0', '', '', '300'), self.commands)
        self.assertIn(('v-change-dns-record', 'clientone', 'site.example', '7', 'www',
                       'A', '192.0.2.2', '0', '', '600'), self.commands)

    def test_dns_record_id_change_uses_owned_zone_and_free_id(self):
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-dns-domains':
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-dns-records':
                return json.dumps({'7': {'RECORD': 'www'}, '8': {'RECORD': 'mail'}})
            return ''

        self.service.runner = runner
        fields = dict(customer='clientone', kind='dns-records', domain='site.example',
                      operation='id-change', record_id='7', new_record_id='9')
        self.request('resellerone', 'resource-change', **fields)
        self.assertIn(('v-change-dns-record-id', 'clientone', 'site.example', '7', '9'),
                      self.commands)
        before = len(self.commands)
        for invalid in ('8', '0', '0009', '9;bad'):
            with self.subTest(new_id=invalid), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change',
                             **(fields | {'new_record_id': invalid}))
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change',
                         **(fields | {'customer': 'clienttwo'}))
        self.assertFalse(any(command[0] == 'v-change-dns-record-id'
                             for command in self.commands[before:]))
        self.assertTrue(all(command[1] == 'clientone'
                            for command in self.commands[before:] if len(command) > 1))

    def test_certificate_reveal_requires_owned_domain_and_explicit_action(self):
        certificate = {'CRT': '-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----',
                       'KEY': '-----BEGIN PRIVATE KEY-----\nfixture\n-----END PRIVATE KEY-----',
                       'CA': '', 'SUBJECT': 'site.example', 'ALIASES': '',
                       'NOT_BEFORE': 'Jan 1 00:00:00 2026 GMT',
                       'NOT_AFTER': 'Jan 1 00:00:00 2027 GMT',
                       'SIGNATURE': 'ecdsa-with-SHA256', 'PUB_KEY': '256 bit',
                       'ISSUER': 'Example CA'}

        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-web-domains':
                return json.dumps({'site.example': {'SSL': 'yes'}})
            if args[0] == 'v-list-web-domain-ssl':
                return json.dumps({'site.example': certificate})
            return ''

        self.service.runner = runner
        with mock.patch.object(self.service, 'services', return_value={'web': True}), \
             mock.patch.object(self.service, '_web_domain', return_value={'SSL': 'yes'}):
            metadata = self.service._certificate_details('clientone', 'site.example', 'web')
            self.assertNotIn('KEY', metadata)
            self.assertNotIn('CRT', metadata)
            result = self.request('resellerone', 'certificate-show', customer='clientone',
                                  kind='web', domain='site.example')
            self.assertEqual(result['certificate_secret']['pem']['KEY'], certificate['KEY'])
            before = len(self.commands)
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'certificate-show', customer='clienttwo',
                             kind='web', domain='site.example')
            self.assertEqual(len(self.commands), before)

    def test_dns_record_edit_and_mail_account_changes_require_membership(self):
        cluster = {'value': ''}
        dns_templates_allowed = {'value': 'yes'}
        def runner(*args):
            self.commands.append(args)
            listings = {
                'v-list-dns-domains': {'site.example': {}},
                'v-list-dns-domain': {'site.example': {'TTL': '14400', 'SOA': 'ns1.site.example',
                                                       'DNSSEC': 'no', 'TPL': 'default'}},
                'v-list-dns-records': {'7': {'RECORD': 'www', 'TYPE': 'A', 'VALUE': '192.0.2.1'}},
                'v-list-mail-domains': {'site.example': {}},
                'v-list-mail-domain': {'site.example': {'ANTISPAM': 'no', 'ANTIVIRUS': 'no',
                                                        'DKIM': 'yes', 'REJECT': 'no',
                                                        'CATCHALL': ''}},
                'v-list-mail-accounts': {'alice': {'QUOTA': '100', 'SUSPENDED': 'no',
                                                   'ALIAS': 'sales', 'FWD': 'owner@example.net'}},
            }
            if args[0] == 'v-list-dns-templates':
                return json.dumps(['default', 'gmail'])
            if args[0] == 'v-list-sys-config':
                return json.dumps({'config': {'DNS_CLUSTER_SYSTEM': cluster['value'],
                                              'SUPPORT_DNSSEC': 'yes',
                                              'POLICY_USER_EDIT_DNS_TEMPLATES': dns_templates_allowed['value'],
                                              'ANTISPAM_SYSTEM': 'spamd',
                                              'ANTIVIRUS_SYSTEM': ''}})
            return json.dumps(listings[args[0]]) if args[0] in listings else ''
        self.service.runner = runner
        record = dict(customer='clientone', kind='dns-records', operation='change',
                      domain='site.example', record='www', record_type='A',
                      value='192.0.2.2', priority='0')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', record_id='8', **record)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', record_id='7',
                         **dict(record, customer='clienttwo'))
        self.request('resellerone', 'resource-change', record_id='7', **record)
        self.assertIn(('v-change-dns-record', 'clientone', 'site.example', '7',
                       'www', 'A', '192.0.2.2', '0'), self.commands)
        zone = self.request('resellerone', 'resource-list', customer='clientone',
                            kind='dns-domain', domain='site.example')
        self.assertEqual(zone['item']['SOA'], 'ns1.site.example')
        self.assertFalse(zone['dnssec_available'])
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='dns',
                         operation='dnssec', domain='site.example', status='yes')
        cluster['value'] = 'hestia-zone'
        self.request('resellerone', 'resource-change', customer='clientone', kind='dns',
                     operation='dnssec', domain='site.example', status='yes')
        self.assertIn(('v-change-dns-domain-dnssec', 'clientone', 'site.example', 'yes'), self.commands)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='dns',
                         operation='dnssec', domain='site.example', status='no')
        self.request('resellerone', 'resource-change', customer='clientone', kind='dns',
                     operation='dnssec', domain='site.example', status='no', confirm='site.example')
        self.assertIn(('v-change-dns-domain-dnssec', 'clientone', 'site.example', 'no'), self.commands)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='dns',
                         operation='template', domain='site.example', template='gmail', confirm='wrong')
        self.request('resellerone', 'resource-change', customer='clientone', kind='dns',
                     operation='ttl', domain='site.example', ttl='3600')
        for operation, field, value in (('ip', 'ip', 'not-an-ip'),
                                        ('exp', 'exp', '2026-02-30')):
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer='clientone', kind='dns',
                             operation=operation, domain='site.example', **{field: value})
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer='clienttwo', kind='dns',
                             operation=operation, domain='site.example', **{field: value})
        self.request('resellerone', 'resource-change', customer='clientone', kind='dns',
                     operation='ip', domain='site.example', ip='192.0.2.9')
        self.request('resellerone', 'resource-change', customer='clientone', kind='dns',
                     operation='exp', domain='site.example', exp='2027-12-31')
        self.request('resellerone', 'resource-change', customer='clientone', kind='dns',
                     operation='template', domain='site.example', template='gmail', confirm='site.example')
        self.assertIn(('v-change-dns-domain-ttl', 'clientone', 'site.example', '3600'), self.commands)
        self.assertIn(('v-change-dns-domain-ip', 'clientone', 'site.example', '192.0.2.9'), self.commands)
        self.assertIn(('v-change-dns-domain-exp', 'clientone', 'site.example', '2027-12-31'), self.commands)
        self.assertIn(('v-change-dns-domain-tpl', 'clientone', 'site.example', 'gmail'), self.commands)
        dns_templates_allowed['value'] = 'no'
        self.assertFalse(self.request('resellerone', 'resource-list', customer='clientone',
                                      kind='dns-domain', domain='site.example')['templates_editable'])
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='dns',
                         operation='template', domain='site.example', template='gmail', confirm='site.example')
        mail_domain = self.request('resellerone', 'resource-list', customer='clientone',
                                   kind='mail-domain', domain='site.example')
        self.assertEqual(mail_domain['item']['DKIM'], 'yes')
        self.assertFalse(mail_domain['protection_available']['antivirus'])
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='mail',
                         operation='antivirus-enable', domain='site.example')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='mail',
                         operation='dkim-disable', domain='site.example', confirm='wrong')
        self.request('resellerone', 'resource-change', customer='clientone', kind='mail',
                     operation='antispam-enable', domain='site.example')
        self.request('resellerone', 'resource-change', customer='clientone', kind='mail',
                     operation='catchall-set', domain='site.example', email='sink@example.net')
        self.assertIn(('v-add-mail-domain-antispam', 'clientone', 'site.example'), self.commands)
        self.assertIn(('v-add-mail-domain-catchall', 'clientone', 'site.example', 'sink@example.net'),
                      self.commands)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='mail-accounts',
                         operation='quota', domain='site.example', account='bob', quota='200')
        self.request('resellerone', 'resource-change', customer='clientone', kind='mail-accounts',
                     operation='quota', domain='site.example', account='alice', quota='200')
        self.assertIn(('v-change-mail-account-quota', 'clientone', 'site.example', 'alice', '200'), self.commands)
        with mock.patch.object(self.service, '_run_with_password') as secret_call:
            self.request('resellerone', 'resource-change', customer='clientone', kind='mail-accounts',
                         operation='password', domain='site.example', account='alice',
                         password='long-password-123')
            secret_call.assert_called_once_with('v-change-mail-account-password', 'clientone',
                                                'site.example', 'alice', password='long-password-123')
        self.request('resellerone', 'resource-change', customer='clientone', kind='mail-accounts',
                     operation='suspend', domain='site.example', account='alice')
        self.assertIn(('v-suspend-mail-account', 'clientone', 'site.example', 'alice'), self.commands)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='mail-accounts',
                         operation='alias-delete', domain='site.example', account='alice',
                         alias='private', confirm='private')
        self.request('resellerone', 'resource-change', customer='clientone', kind='mail-accounts',
                     operation='alias-delete', domain='site.example', account='alice',
                     alias='sales', confirm='sales')
        self.request('resellerone', 'resource-change', customer='clientone', kind='mail-accounts',
                     operation='forward-delete', domain='site.example', account='alice',
                     forward='owner@example.net', confirm='owner@example.net')
        self.assertIn(('v-delete-mail-account-alias', 'clientone', 'site.example', 'alice', 'sales'), self.commands)
        self.assertIn(('v-delete-mail-account-forward', 'clientone', 'site.example', 'alice',
                       'owner@example.net'), self.commands)

    def test_dnssec_public_key_is_limited_to_owned_signed_zone(self):
        key = {'RECORD': 'site.example. IN DNSKEY 257 3 13 PUBLICKEY',
               'DS': 'site.example. IN DS 12345 13 2 ABCDEF',
               'KEY': 'PUBLICKEY',
               'KEYTAG': '12345', 'FLAG': '257', 'ALGORITHM': '13',
               'PRIVATE': 'must not be exposed'}
        signed = {'value': 'yes'}
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-dns-domains':
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-dns-domain':
                return json.dumps({'site.example': {'DNSSEC': signed['value']}})
            if args[0] == 'v-list-dnssec-public-key':
                return json.dumps({'site.example': key})
            if args[0] == 'v-list-sys-config':
                return json.dumps({'config': {'DNS_CLUSTER_SYSTEM': 'hestia-zone',
                                              'SUPPORT_DNSSEC': 'yes'}})
            return ''
        self.service.runner = runner
        request = dict(customer='clientone', kind='dns-domain', domain='site.example')
        response = self.request('resellerone', 'resource-list', **request)
        self.assertEqual(response['dnssec_key']['DS'], key['DS'])
        self.assertEqual(response['dnssec_key']['KEY'], key['KEY'])
        self.assertNotIn('PRIVATE', response['dnssec_key'])
        self.assertIn(('v-list-dnssec-public-key', 'clientone', 'site.example', 'json'), self.commands)
        before = len(self.commands)
        with self.assertRaises(reseller.Refused):
            self.request('resellertwo', 'resource-list', **request)
        self.assertEqual(len(self.commands), before)
        key['DS'] = 'bad\nPRIVATE KEY'
        response = self.request('resellerone', 'resource-list', **request)
        self.assertIsNone(response['dnssec_key'])
        self.assertIn('public key', response['dnssec_key_error'])
        key['DS'] = 'site.example. IN DS 12345 13 2 ABCDEF'
        key['KEY'] = 'bad\nPRIVATE KEY'
        response = self.request('resellerone', 'resource-list', **request)
        self.assertIsNone(response['dnssec_key'])
        key['KEY'] = 'PUBLICKEY'
        signed['value'] = 'no'
        before = len(self.commands)
        response = self.request('resellerone', 'resource-list', **request)
        self.assertIsNone(response['dnssec_key'])
        self.assertNotIn('v-list-dnssec-public-key', [args[0] for args in self.commands[before:]])

    def test_mail_delivery_modes_require_ownership_and_safe_transitions(self):
        account = {'FWD': '', 'FWD_ONLY': 'no'}
        fail_delete = {'value': False}
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-mail-domains':
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-mail-accounts':
                return json.dumps({'alice': account})
            if args[0] == 'v-delete-mail-account-forward' and fail_delete['value']:
                raise reseller.Refused('native deletion failed')
            return ''
        self.service.runner = runner
        def change(operation, customer='clientone', **fields):
            return self.request('resellerone', 'resource-change', customer=customer,
                                kind='mail-accounts', domain='site.example',
                                account='alice', operation=operation, **fields)
        with self.assertRaises(reseller.Refused):
            change('discard-enable', customer='clienttwo', confirm='alice')
        with self.assertRaises(reseller.Refused):
            change('forward-only-enable')
        with self.assertRaises(reseller.Refused):
            change('discard-enable', confirm='wrong')
        change('discard-enable', confirm='alice')
        self.assertEqual(self.commands[-2:], [
            ('v-add-mail-account-forward', 'clientone', 'site.example', 'alice', ':blackhole:'),
            ('v-add-mail-account-fwd-only', 'clientone', 'site.example', 'alice')])
        account['FWD'] = ':blackhole:'
        account['FWD_ONLY'] = 'yes'
        with self.assertRaises(reseller.Refused):
            change('forward-add', forward='owner@example.net')
        with self.assertRaises(reseller.Refused):
            change('forward-only-disable')
        fail_delete['value'] = True
        with self.assertRaisesRegex(reseller.Refused, 'removal did not finish'):
            change('discard-disable', confirm='alice')
        self.assertEqual(self.commands[-2:], [
            ('v-delete-mail-account-fwd-only', 'clientone', 'site.example', 'alice'),
            ('v-delete-mail-account-forward', 'clientone', 'site.example', 'alice', ':blackhole:')])
        fail_delete['value'] = False
        account['FWD_ONLY'] = 'no'
        change('discard-disable', confirm='alice')
        self.assertEqual(self.commands[-1],
                         ('v-delete-mail-account-forward', 'clientone', 'site.example',
                          'alice', ':blackhole:'))
        before = len(self.commands)
        change('discard-enable', confirm='alice')
        self.assertEqual([args for args in self.commands[before:]
                          if args[0].startswith('v-add-mail-account')], [
            ('v-add-mail-account-fwd-only', 'clientone', 'site.example', 'alice')])
        account['FWD'] = 'owner@example.net'
        change('forward-only-enable')
        self.assertIn(('v-add-mail-account-fwd-only', 'clientone', 'site.example', 'alice'),
                      self.commands)
        account['FWD_ONLY'] = 'yes'
        with self.assertRaises(reseller.Refused):
            change('forward-delete', forward='owner@example.net', confirm='owner@example.net')
        change('forward-only-disable')
        self.assertIn(('v-delete-mail-account-fwd-only', 'clientone', 'site.example', 'alice'),
                      self.commands)

    def test_mailbox_creation_options_validate_before_add_and_report_partial_failure(self):
        fail_alias = {'value': False}
        existing = {}
        secret = Path(self.temporary.name) / 'mail-secret'
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-mail-domains':
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-mail-accounts':
                return json.dumps(existing)
            if args[0] == 'v-add-mail-account-alias' and fail_alias['value']:
                raise reseller.Refused('native alias failure')
            return ''
        self.service.runner = runner
        base = dict(customer='clientone', kind='mail-accounts', operation='add',
                    domain='site.example', account='alice', password='mail-secret-123')
        for invalid in ({'quota': '-1'}, {'aliases': 'bad;alias'},
                        {'aliases': 'alice'}, {'forwards': 'bad address'},
                        {'forwards': 'x@bad..com'},
                        {'forwards': 'a' * 65 + '@example.net'},
                        {'forwards': 'x@example.net, X@example.net'},
                        {'discard_all': 'yes', 'forwards': 'x@example.net'},
                        {'forward_only': 'yes'}, {'forward_only': 'maybe'}):
            with self.subTest(invalid=invalid), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', **(base | invalid))
        with self.assertRaises(reseller.Refused):
            self.request('resellertwo', 'resource-change', **base)
        existing['bob'] = {'ALIAS': 'sales,contact'}
        with self.assertRaisesRegex(reseller.Refused, 'Alias already exists'):
            self.request('resellerone', 'resource-change', **(base | {'aliases': 'sales'}))
        with self.assertRaisesRegex(reseller.Refused, 'Mailbox name already exists'):
            self.request('resellerone', 'resource-change', **(base | {'account': 'BOB'}))
        existing.clear()
        self.assertFalse(any(args[0] == 'v-add-mail-account' for args in self.commands))
        options = dict(quota='500', aliases='sales, contact',
                       forwards='owner@example.net\nother@example.org', forward_only='yes')
        secret.write_text('mail-secret-123\n')
        with mock.patch.object(self.service, '_secret', return_value=str(secret)):
            self.request('resellerone', 'resource-change', **(base | options))
        self.assertFalse(secret.exists())
        mutations = [args for args in self.commands if args[0].startswith('v-add-mail-account')]
        self.assertEqual(mutations, [
            ('v-add-mail-account', 'clientone', 'site.example', 'alice', str(secret), '500'),
            ('v-add-mail-account-alias', 'clientone', 'site.example', 'alice', 'sales'),
            ('v-add-mail-account-alias', 'clientone', 'site.example', 'alice', 'contact'),
            ('v-add-mail-account-forward', 'clientone', 'site.example', 'alice', 'owner@example.net'),
            ('v-add-mail-account-forward', 'clientone', 'site.example', 'alice', 'other@example.org'),
            ('v-add-mail-account-fwd-only', 'clientone', 'site.example', 'alice'),
        ])
        before = len(self.commands)
        secret.write_text('mail-secret-123\n')
        with mock.patch.object(self.service, '_secret', return_value=str(secret)):
            self.request('resellerone', 'resource-change',
                         **(base | {'account': 'discard', 'discard_all': 'yes'}))
        self.assertEqual([args for args in self.commands[before:]
                          if args[0].startswith('v-add-mail-account')], [
            ('v-add-mail-account', 'clientone', 'site.example', 'discard', str(secret), 'unlimited'),
            ('v-add-mail-account-forward', 'clientone', 'site.example', 'discard', ':blackhole:'),
            ('v-add-mail-account-fwd-only', 'clientone', 'site.example', 'discard')])
        self.assertFalse(secret.exists())
        fail_alias['value'] = True
        secret.write_text('mail-secret-123\n')
        with mock.patch.object(self.service, '_secret', return_value=str(secret)):
            with self.assertRaisesRegex(reseller.Refused, 'MAIL account was created'):
                self.request('resellerone', 'resource-change', **(base | {'aliases': 'sales'}))
        self.assertFalse(secret.exists())

    def test_dns_record_types_and_suspension_require_membership(self):
        state = {'suspended': 'no'}
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-dns-domains':
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-dns-records':
                return json.dumps({'7': {'RECORD': 'www', 'TYPE': 'A',
                                          'VALUE': '192.0.2.1',
                                          'SUSPENDED': state['suspended']}})
            return ''
        self.service.runner = runner
        def change(operation, customer='clientone', **fields):
            return self.request('resellerone', 'resource-change', customer=customer,
                                kind='dns-records', domain='site.example',
                                operation=operation, **fields)
        with self.assertRaises(reseller.Refused):
            change('suspend', customer='clienttwo', record_id='7')
        with self.assertRaises(reseller.Refused):
            change('suspend', record_id='8')
        with self.assertRaises(reseller.Refused):
            change('unsuspend', record_id='7')
        change('suspend', record_id='7')
        self.assertIn(('v-suspend-dns-record', 'clientone', 'site.example', '7'), self.commands)
        state['suspended'] = 'yes'
        with self.assertRaises(reseller.Refused):
            change('suspend', record_id='7')
        change('unsuspend', record_id='7')
        self.assertIn(('v-unsuspend-dns-record', 'clientone', 'site.example', '7'), self.commands)
        for record_type in reseller.DNS_RECORD_TYPES:
            with self.subTest(record_type=record_type):
                change('change', record_id='7', record='www', record_type=record_type,
                       value='test-value', priority='0')
        change('change', record_id='7', record='_sip._tcp', record_type='SRV',
               value='5 5060 sip.site.example.', priority='10')
        self.assertIn(('v-change-dns-record', 'clientone', 'site.example', '7',
                       '_sip._tcp', 'SRV', '10 5 5060 sip.site.example.', '10'),
                      self.commands)
        with self.assertRaises(reseller.Refused):
            change('change', record_id='7', record='www', record_type='ANY',
                   value='test-value', priority='0')
        self.assertFalse(any(command[0] == 'v-change-dns-record' and command[5] == 'ANY'
                             for command in self.commands))

    def test_dns_name_servers_are_validated_before_zone_creation(self):
        def add(customer='clientone', **fields):
            return self.request('resellerone', 'resource-change', customer=customer,
                                kind='dns', operation='add', domain='site.example',
                                ip='192.0.2.10', **fields)
        for fields in ({'ns1': 'ns1.site.example'},
                       {'ns1': 'ns1.site.example', 'ns3': 'ns3.site.example'},
                       {'ns1': 'ns1.site.example', 'ns2': 'ns1.site.example'},
                       {'ns1': 'invalid;host', 'ns2': 'ns2.site.example'}):
            with self.subTest(fields=fields), self.assertRaises(reseller.Refused):
                add(**fields)
        with self.assertRaises(reseller.Refused):
            add(customer='clienttwo', ns1='ns1.site.example', ns2='ns2.site.example')
        self.assertEqual(self.commands, [])
        add(ns1='ns1.site.example', ns2='ns2.site.example')
        self.assertEqual(self.commands, [('v-add-dns-domain', 'clientone',
                                          'site.example', '192.0.2.10',
                                          'ns1.site.example', 'ns2.site.example')])

    def test_dns_creation_matches_native_advanced_options_and_policy(self):
        policy = {'templates': 'yes', 'dnssec': 'yes', 'fail_ttl': False}
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-sys-config':
                return json.dumps({'config': {
                    'DNS_CLUSTER_SYSTEM': 'hestia-zone',
                    'SUPPORT_DNSSEC': policy['dnssec'],
                    'POLICY_USER_EDIT_DNS_TEMPLATES': policy['templates']}})
            if args[0] == 'v-list-dns-templates':
                return json.dumps(['default', 'custom'])
            if args[0] == 'v-list-dns-domains':
                return '{}'
            if args[0] == 'v-change-dns-domain-ttl' and policy['fail_ttl']:
                raise reseller.Refused('native failure')
            return ''
        self.service.runner = runner
        listing = self.request('resellerone', 'resource-list', customer='clientone', kind='dns')
        self.assertTrue(listing['dnssec_available'])
        self.assertEqual(listing['templates'], ['default', 'custom'])
        base = dict(customer='clientone', kind='dns', operation='add',
                    domain='site.example', ip='192.0.2.10',
                    ns1='ns1.site.example', ns2='ns2.site.example')
        for invalid in ({'dnssec': 'yes;id'}, {'dnssec': 'yes'}, {'template': 'missing'},
                        {'exp': '2027-02-30'}, {'ttl': '0'}, {'ttl': 300}):
            with self.subTest(invalid=invalid), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', **(base | invalid))
        self.assertFalse(any(args[0] == 'v-add-dns-domain' for args in self.commands))
        with self.assertRaises(reseller.Refused):
            self.request('resellertwo', 'resource-change', **(base | {'dnssec': 'yes'}))
        self.request('resellerone', 'resource-change', **(base | {
            'ns1': 'ns1.provider.test', 'ns2': 'ns2.provider.test',
            'dnssec': 'yes', 'template': 'custom', 'exp': '2027-12-08', 'ttl': '300'}))
        self.assertIn(('v-add-dns-domain', 'clientone', 'site.example', '192.0.2.10',
                       'ns1.provider.test', 'ns2.provider.test', '', '', '', '', '', '',
                       '', 'yes'), self.commands)
        self.assertIn(('v-change-dns-domain-tpl', 'clientone', 'site.example', 'custom'),
                      self.commands)
        self.assertIn(('v-change-dns-domain-exp', 'clientone', 'site.example', '2027-12-08'),
                      self.commands)
        self.assertIn(('v-change-dns-domain-ttl', 'clientone', 'site.example', '300'),
                      self.commands)
        self.assertIn(('v-change-dns-domain-dnssec', 'clientone', 'site.example', 'yes'),
                      self.commands)
        policy['templates'] = 'no'
        policy['dnssec'] = 'no'
        before = sum(args[0] == 'v-add-dns-domain' for args in self.commands)
        for invalid in ({'template': 'custom'}, {'dnssec': 'yes'}):
            with self.subTest(policy=invalid), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', **(base | invalid))
        self.assertEqual(sum(args[0] == 'v-add-dns-domain' for args in self.commands), before)
        policy['fail_ttl'] = True
        with self.assertRaisesRegex(reseller.Refused, 'zone was created'):
            self.request('resellerone', 'resource-change', **(base | {'ttl': '600'}))

    def test_mail_creation_options_are_validated_before_native_add(self):
        fail_webmail = {'value': False}
        secret_paths = []
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-sys-config':
                return json.dumps({'config': {
                    'ANTISPAM_SYSTEM': 'spamd', 'ANTIVIRUS_SYSTEM': 'clamav',
                    'DNS_SYSTEM': 'bind9', 'WEB_SYSTEM': 'nginx', 'IMAP_SYSTEM': 'dovecot',
                    'WEBMAIL_ALIAS': 'webmail', 'WEBMAIL_SYSTEM': 'roundcube'}})
            if args[0] in ('v-list-mail-domains', 'v-list-dns-domains'):
                return '{}'
            if args[0] == 'v-add-mail-domain-webmail' and fail_webmail['value']:
                raise reseller.Refused('native failure')
            if args[0] == 'v-add-mail-domain-smtp-relay':
                secret_paths.append(Path(args[5]))
                self.assertEqual(secret_paths[-1].read_text(), 'relay-secret\n')
                self.assertNotIn('relay-secret', args)
            return ''
        self.service.runner = runner
        listing = self.request('resellerone', 'resource-list', customer='clientone', kind='mail')
        self.assertTrue(listing['protection_available']['antivirus'])
        self.assertEqual(listing['webmail_options'], ['roundcube'])
        base = dict(customer='clientone', kind='mail', operation='add', domain='site.example')
        fields = dict(antispam='no', antivirus='yes', dkim='yes', reject='no',
                      selector='custom', webmail='roundcube', relay_enabled='yes',
                      relay_host='smtp.example.test', relay_port='587',
                      relay_user='sender@example.test', relay_password='relay-secret')
        for invalid in ({'reject': 'yes'}, {'selector': 'bad;selector'},
                        {'webmail': 'missing'}, {'relay_host': 'bad host'},
                        {'relay_port': '65536'}, {'antivirus': 'maybe'}):
            with self.subTest(invalid=invalid), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', **(base | fields | invalid))
        with self.assertRaises(reseller.Refused):
            self.request('resellertwo', 'resource-change', **(base | fields))
        self.assertFalse(any(args[0] == 'v-add-mail-domain' for args in self.commands))
        with mock.patch.object(self.service, '_dkim_selector_applied', return_value=True):
            self.request('resellerone', 'resource-change', **(base | fields))
        self.assertIn(('v-add-mail-domain', 'clientone', 'site.example', 'no', 'yes',
                       'yes', '2048', '', 'no', 'custom'), self.commands)
        self.assertIn(('v-add-mail-domain-webmail', 'clientone', 'site.example', 'roundcube'),
                      self.commands)
        self.assertTrue(secret_paths and not secret_paths[0].exists())
        fail_webmail['value'] = True
        with mock.patch.object(self.service, '_dkim_selector_applied', return_value=True):
            with self.assertRaisesRegex(reseller.Refused, 'MAIL domain was created'):
                self.request('resellerone', 'resource-change', **(base | fields))

    def test_mail_autoreply_message_is_read_only_for_selected_owned_mailbox(self):
        suspended = {'value': 'no'}
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-mail-domains':
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-mail-accounts':
                return json.dumps({'alice': {'AUTOREPLY': 'yes',
                                             'SUSPENDED': suspended['value']},
                                   'bob': {'AUTOREPLY': 'no', 'SUSPENDED': 'no'}})
            if args[0] == 'v-list-mail-account-autoreply':
                return json.dumps({'alice': {'MSG': 'First\\nSecond'}})
            return ''
        self.service.runner = runner
        fields = dict(customer='clientone', kind='mail-accounts',
                      domain='site.example', account='alice')
        with self.assertRaises(reseller.Refused):
            self.request('resellertwo', 'resource-list', **fields)
        self.assertEqual(self.commands, [])
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-list', **(fields | {'account': 'missing'}))
        self.assertFalse(any(command[0] == 'v-list-mail-account-autoreply'
                             for command in self.commands))
        self.commands.clear()
        listing = self.request('resellerone', 'resource-list',
                               **(fields | {'account': ''}))
        self.assertEqual(set(listing['accounts']), {'alice', 'bob'})
        self.assertFalse(any(command[0] == 'v-list-mail-account-autoreply'
                             for command in self.commands))
        selected = self.request('resellerone', 'resource-list', **fields)
        self.assertEqual(selected['selected_account'], 'alice')
        self.assertEqual(set(selected['accounts']), {'alice'})
        self.assertEqual(selected['autoreply_message'], 'First\nSecond')
        self.assertIn(('v-list-mail-account-autoreply', 'clientone',
                       'site.example', 'alice', 'json'), self.commands)
        self.commands.clear()
        suspended['value'] = 'yes'
        selected = self.request('resellerone', 'resource-list', **fields)
        self.assertEqual(selected['autoreply_message'], '')
        self.assertFalse(any(command[0] == 'v-list-mail-account-autoreply'
                             for command in self.commands))

    def test_mail_autoreply_requires_owned_account_and_safe_message(self):
        account_state = {'AUTOREPLY': 'no'}

        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-mail-domains':
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-mail-accounts':
                return json.dumps({'alice': account_state})
            return ''

        self.service.runner = runner
        base = dict(customer='clientone', kind='mail-accounts', domain='site.example',
                    account='alice')
        for changed in (dict(customer='clienttwo'), dict(account='bob'),
                        dict(message=r'bad\c'), dict(message='bad\rmessage'),
                        dict(message='-n hidden')):
            with self.subTest(changed=changed), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', operation='autoreply-set',
                             **{**base, 'message': 'Away', **changed})
        self.request('resellerone', 'resource-change', operation='autoreply-set',
                     message='Away\nBack soon', **base)
        self.assertIn(('v-add-mail-account-autoreply', 'clientone', 'site.example',
                       'alice', r'Away\nBack soon'), self.commands)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', operation='autoreply-disable',
                         confirm='alice', **base)
        account_state['AUTOREPLY'] = 'yes'
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', operation='autoreply-disable',
                         confirm='wrong', **base)
        self.request('resellerone', 'resource-change', operation='autoreply-disable',
                     confirm='alice', **base)
        self.assertIn(('v-delete-mail-account-autoreply', 'clientone', 'site.example',
                       'alice'), self.commands)

    def test_manual_ssl_uses_owned_domain_and_temporary_pem_files(self):
        web = {'SSL': 'no', 'SSL_FORCE': 'no', 'SSL_HSTS': 'no', 'LETSENCRYPT': 'no'}
        mail = {'SSL': 'no', 'LETSENCRYPT': 'no'}
        temporary_paths = []

        def runner(*args):
            self.commands.append(args)
            command = args[0]
            if command == 'v-list-web-domains':
                return json.dumps({'site.example': web})
            if command == 'v-list-web-domain':
                return json.dumps({'site.example': web})
            if command == 'v-list-mail-domains':
                return json.dumps({'site.example': mail})
            if command == 'v-list-mail-domain':
                return json.dumps({'site.example': mail})
            if command in ('v-add-web-domain-ssl', 'v-change-web-domain-sslcert',
                           'v-add-mail-domain-ssl', 'v-change-mail-domain-sslcert'):
                folder = Path(args[3])
                temporary_paths.append(folder)
                self.assertIn('BEGIN CERTIFICATE', (folder / 'site.example.crt').read_text())
                self.assertIn('BEGIN PRIVATE KEY', (folder / 'site.example.key').read_text())
                (web if '-web-' in command else mail)['SSL'] = 'yes'
            elif command in ('v-delete-web-domain-ssl', 'v-delete-mail-domain-ssl'):
                (web if command == 'v-delete-web-domain-ssl' else mail)['SSL'] = 'no'
            elif command.endswith('-ssl-force'):
                web['SSL_FORCE'] = 'yes' if command.startswith('v-add') else 'no'
            elif command.endswith('-ssl-hsts'):
                web['SSL_HSTS'] = 'yes' if command.startswith('v-add') else 'no'
            return ''

        self.service.runner = runner
        certificate = '-----BEGIN CERTIFICATE-----\nZGVtbw==\n-----END CERTIFICATE-----'
        # Deliberately invalid fixture; the fake runner checks only the file flow.
        private_key = f"-----BEGIN {'PRIVATE KEY'}-----\nZGVtbw==\n-----END {'PRIVATE KEY'}-----"
        base = dict(customer='clientone', domain='site.example')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', kind='web', operation='ssl-install',
                         certificate=certificate, private_key=private_key,
                         **dict(base, customer='clienttwo'))
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', kind='web', operation='ssl-install',
                         certificate='invalid', private_key=private_key, **base)
        self.request('resellerone', 'resource-change', kind='web', operation='ssl-install',
                     certificate=certificate, private_key=private_key, **base)
        self.assertTrue(temporary_paths and not temporary_paths[0].exists())
        self.request('resellerone', 'resource-change', kind='web', operation='ssl-install',
                     certificate=certificate, private_key=private_key, **base)
        self.assertIn(('v-change-web-domain-sslcert', 'clientone', 'site.example',
                       str(temporary_paths[-1])), self.commands)
        self.assertFalse(temporary_paths[-1].exists())
        web['LETSENCRYPT'] = 'yes'
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', kind='web', operation='ssl-install',
                         certificate=certificate, private_key=private_key, **base)
        web['LETSENCRYPT'] = 'no'
        for operation in ('ssl-force-enable', 'ssl-force-disable',
                          'ssl-hsts-enable', 'ssl-hsts-disable'):
            self.request('resellerone', 'resource-change', kind='web', operation=operation, **base)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', kind='web', operation='ssl-delete',
                         confirm='wrong', **base)
        self.request('resellerone', 'resource-change', kind='web', operation='ssl-delete',
                     confirm='site.example', **base)
        self.request('resellerone', 'resource-change', kind='mail', operation='ssl-install',
                     certificate=certificate, private_key=private_key, **base)
        self.assertTrue(not temporary_paths[-1].exists())
        self.request('resellerone', 'resource-change', kind='mail', operation='ssl-install',
                     certificate=certificate, private_key=private_key, **base)
        self.assertIn(('v-change-mail-domain-sslcert', 'clientone', 'site.example',
                       str(temporary_paths[-1])), self.commands)
        self.assertFalse(temporary_paths[-1].exists())
        mail['LETSENCRYPT'] = 'yes'
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', kind='mail', operation='ssl-install',
                         certificate=certificate, private_key=private_key, **base)
        mail['LETSENCRYPT'] = 'no'
        self.request('resellerone', 'resource-change', kind='mail', operation='ssl-delete',
                     confirm='site.example', **base)

    def test_letsencrypt_uses_owned_domains_and_only_attached_aliases(self):
        web = {'SSL': 'no', 'LETSENCRYPT': 'no', 'ALIAS': 'www.site.example,alt.site.example',
               'SSL_FORCE': 'no', 'SSL_HSTS': 'no'}
        mail = {'SSL': 'no', 'LETSENCRYPT': 'no'}
        (self.service.hestia / 'conf').mkdir()
        (self.service.hestia / 'conf/hestia.conf').write_text("WEB_SYSTEM='apache2'\n")

        def runner(*args):
            self.commands.append(args)
            command = args[0]
            if command in ('v-list-web-domains', 'v-list-web-domain'):
                return json.dumps({'site.example': web})
            if command in ('v-list-mail-domains', 'v-list-mail-domain'):
                return json.dumps({'site.example': mail})
            if command == 'v-add-letsencrypt-domain':
                target = mail if args[4] == 'yes' else web
                target.update(SSL='yes', LETSENCRYPT='yes')
            elif command == 'v-delete-letsencrypt-domain':
                target = mail if len(args) > 4 and args[4] == 'yes' else web
                target.update(SSL='no', LETSENCRYPT='no')
            return ''

        self.service.runner = runner
        base = dict(customer='clientone', domain='site.example')
        for invalid in (['foreign.example'], ['www.site.example', 'www.site.example'],
                        ['www.site.example', 42]):
            with self.subTest(aliases=invalid), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', kind='web',
                             operation='letsencrypt-enable', le_aliases=invalid,
                             key_algo='ecdsa-256', **base)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', kind='web',
                         operation='letsencrypt-enable', le_aliases=[],
                         key_algo='unsupported', **base)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', kind='web',
                         operation='letsencrypt-enable', le_aliases=[],
                         key_algo='ecdsa-256', **dict(base, customer='clienttwo'))
        self.assertFalse(any(command[0] == 'v-add-letsencrypt-domain' for command in self.commands))
        self.request('resellerone', 'resource-change', kind='web',
                     operation='letsencrypt-enable', le_aliases=['www.site.example'],
                     key_algo='ecdsa-256', **base)
        self.assertIn(('v-add-letsencrypt-domain', 'clientone', 'site.example',
                       'www.site.example', '', 'ecdsa-256'), self.commands)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', kind='web',
                         operation='letsencrypt-disable', confirm='wrong', **base)
        web['SSL_FORCE'] = 'yes'
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', kind='web',
                         operation='letsencrypt-disable', confirm='site.example', **base)
        web['SSL_FORCE'] = 'no'
        self.request('resellerone', 'resource-change', kind='web',
                     operation='letsencrypt-disable', confirm='site.example', **base)
        self.assertIn(('v-delete-letsencrypt-domain', 'clientone', 'site.example', ''),
                      self.commands)
        self.request('resellerone', 'resource-change', kind='mail',
                     operation='letsencrypt-enable', key_algo='rsa', **base)
        self.assertIn(('v-add-letsencrypt-domain', 'clientone', 'site.example',
                       '', 'yes', 'rsa'), self.commands)
        self.request('resellerone', 'resource-change', kind='mail',
                     operation='letsencrypt-disable', confirm='site.example', **base)
        self.assertIn(('v-delete-letsencrypt-domain', 'clientone', 'site.example',
                       '', 'yes'), self.commands)

    def test_smtp_relay_keeps_password_out_of_argv_and_customer_view(self):
        mail = {'U_SMTP_RELAY': 'false', 'U_SMTP_RELAY_PASSWORD': 'stored-secret'}
        secret_paths = []

        def temporary_secret(value, minimum=12):
            path = Path(self.temporary.name) / 'relay-secret'
            path.write_text(value + '\n')
            return str(path)

        self.service._secret = temporary_secret

        def runner(*args):
            self.commands.append(args)
            if args[0] in ('v-list-mail-domains', 'v-list-mail-domain'):
                return json.dumps({'site.example': mail})
            if args[0] == 'v-list-sys-config':
                return json.dumps({'config': {}})
            if args[0] == 'v-add-mail-domain-smtp-relay':
                secret_paths.append(Path(args[5]))
                self.assertEqual(secret_paths[-1].read_text(),
                                 'fixture-secret-123\n' if len(secret_paths) == 1 else '\n')
                self.assertNotIn('fixture-secret-123', args)
                if len(secret_paths) == 2:
                    secret_paths[-1].unlink()  # Some Hestia versions consume the file.
                mail.update(U_SMTP_RELAY='true', U_SMTP_RELAY_HOST=args[3],
                            U_SMTP_RELAY_PORT=args[6], U_SMTP_RELAY_USERNAME=args[4])
            elif args[0] == 'v-delete-mail-domain-smtp-relay':
                mail['U_SMTP_RELAY'] = 'false'
            return ''

        self.service.runner = runner
        base = dict(customer='clientone', domain='site.example', kind='mail')
        fields = dict(relay_host='smtp.example.test', relay_port='587',
                      relay_user='user@example.test', relay_password='fixture-secret-123')
        for invalid in (dict(relay_host='bad host'), dict(relay_port='65536'),
                        dict(relay_password="bad'quote"), dict(relay_user='bad;user')):
            with self.subTest(invalid=invalid), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', operation='smtp-relay-set',
                             **base, **dict(fields, **invalid))
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', operation='smtp-relay-set',
                         **dict(base, customer='clienttwo'), **fields)
        self.assertFalse(any(command[0] == 'v-add-mail-domain-smtp-relay' for command in self.commands))
        self.request('resellerone', 'resource-change', operation='smtp-relay-set',
                     **base, **fields)
        self.assertTrue(secret_paths and not secret_paths[0].exists())
        self.request('resellerone', 'resource-change', operation='smtp-relay-set',
                     **base, **dict(fields, relay_port='2525', relay_password=''))
        self.assertFalse(secret_paths[-1].exists())
        visible = self.request('resellerone', 'resource-list', customer='clientone',
                               kind='mail-domain', domain='site.example')['item']
        self.assertEqual(visible['U_SMTP_RELAY_HOST'], 'smtp.example.test')
        self.assertNotIn('U_SMTP_RELAY_PASSWORD', visible)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', operation='smtp-relay-disable',
                         confirm='wrong', **base)
        self.request('resellerone', 'resource-change', operation='smtp-relay-disable',
                     confirm='site.example', **base)
        self.assertIn(('v-delete-mail-domain-smtp-relay', 'clientone', 'site.example'),
                      self.commands)

    def test_backup_restore_and_delete_require_owned_list_entry(self):
        backup = 'clientone.2026-12-08_12-00-00.tar'
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user-backups':
                return json.dumps({backup: {'TYPE': 'local'}})
            if args[0] == 'v-list-user-backup':
                return json.dumps({backup: {'WEB': 'site.example.test,sitexexample.test', 'DNS': 'site.example.test',
                                           'MAIL': '', 'DB': 'clientone_db', 'CRON': '2',
                                           'UDIR': 'documents,.bashrc,no'}})
            return ''
        self.service.runner = runner
        for customer, filename in (('clienttwo', backup), ('clientone', 'clienttwo.2026.tar'),
                                   ('clientone', '../clientone.tar')):
            with self.subTest(customer=customer, filename=filename), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer=customer, kind='backup',
                             operation='restore', backup=filename, confirm=filename)
        self.assertFalse(any(command[0] == 'v-schedule-user-restore' for command in self.commands))
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='backup',
                         operation='restore', backup=backup, confirm='wrong')
        self.request('resellerone', 'resource-change', customer='clientone', kind='backup',
                     operation='restore', backup=backup, confirm=backup)
        detail = self.request('resellerone', 'resource-list', customer='clientone',
                              kind='backup-detail', backup=backup)
        self.assertEqual(detail['components']['web'], ['site.example.test', 'sitexexample.test'])
        self.assertEqual(detail['components']['cron'], ['jobs'])
        self.assertEqual(detail['components']['udir'], ['documents', '.bashrc', 'no'])
        for customer, component, object_name in (('clienttwo', 'web', 'site.example.test'),
                                                  ('clientone', 'web', 'foreign.example'),
                                                  ('clientone', 'db', 'site.example.test'),
                                                  ('clientone', 'cron', 'foreign')):
            with self.subTest(customer=customer, component=component), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer=customer, kind='backup',
                             operation='restore-item', backup=backup,
                             component=component, object=object_name,
                             confirm=component + ':' + object_name)
        self.request('resellerone', 'resource-change', customer='clientone', kind='backup',
                     operation='restore-item', backup=backup, component='web',
                     object='site.example.test', confirm='web:site.example.test')
        self.request('resellerone', 'resource-change', customer='clientone', kind='backup',
                     operation='restore-item', backup=backup, component='cron',
                     object='jobs', confirm='cron:jobs')
        self.request('resellerone', 'resource-change', customer='clientone', kind='backup',
                     operation='restore-item', backup=backup, component='udir',
                     object='no', confirm='udir:no')
        for choices in ([], ['web:foreign.example'], ['web:site.example.test', 'web:site.example.test'],
                        ['web:sitexexample.test', 'udir:../other']):
            with self.subTest(choices=choices), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer='clientone', kind='backup',
                             operation='restore-selected', backup=backup, selected=choices,
                             confirm=backup)
        with self.assertRaises(reseller.Refused):
            self.request('resellertwo', 'resource-change', customer='clientone', kind='backup',
                         operation='restore-selected', backup=backup,
                         selected=['web:site.example.test'], confirm=backup)
        self.request('resellerone', 'resource-change', customer='clientone', kind='backup',
                     operation='restore-selected', backup=backup,
                     selected=['web:site.example.test', 'dns:site.example.test', 'cron:jobs',
                               'udir:.bashrc', 'udir:no'], confirm=backup)
        self.request('resellerone', 'resource-change', customer='clientone', kind='backup',
                     operation='delete', backup=backup, confirm=backup)
        self.assertIn(('v-schedule-user-restore', 'clientone', backup), self.commands)
        self.assertIn(('v-schedule-user-restore', 'clientone', backup,
                       r'site\.example\.test', 'no', 'no', 'no', 'no', 'no'), self.commands)
        self.assertIn(('v-schedule-user-restore', 'clientone', backup,
                       'no', 'no', 'no', 'no', 'yes', 'no'), self.commands)
        self.assertIn(('v-schedule-user-restore', 'clientone', backup,
                       'no', 'no', 'no', 'no', 'no', 'n[o]'), self.commands)
        self.assertIn(('v-schedule-user-restore', 'clientone', backup,
                       r'site\.example\.test', r'site\.example\.test', 'no', 'no', 'yes',
                       r'\.bashrc,n[o]'), self.commands)
        self.assertIsNone(re.fullmatch(self.service._backup_selector('site.example.test'),
                                       'sitexexample.test'))
        self.assertIn(('v-delete-user-backup', 'clientone', backup), self.commands)
        with self.assertRaises(reseller.Refused):
            self.service.backup_download(dict(actor='resellerone', action='backup-download',
                                              customer='clienttwo', backup=backup))

    def test_native_domain_delete_collision_is_refused_and_account_order_is_safe(self):
        specific = 'axb.example.test'
        ambiguous = 'a.b.example.test'
        domains = {specific: {}, ambiguous: {}}

        def listing(username, kind, domain=None):
            self.assertEqual(username, 'clientone')
            self.assertEqual(kind, 'web')
            if domain is not None and domain not in domains:
                raise reseller.Refused('missing domain')
            return dict(domains)

        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-delete-web-domain':
                domains.pop(args[2])
            return ''

        with (mock.patch.object(self.service, '_resource', side_effect=listing),
              mock.patch.object(self.service, 'runner', side_effect=runner),
              mock.patch.object(self.service, 'services', return_value={
                  'web': True, 'dns': False, 'mail': False})):
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer='clientone',
                             kind='web', operation='delete', domain=ambiguous,
                             confirm=ambiguous)
            self.assertFalse(self.commands)
            self.service._prepare_native_domain_deletion('clientone')
        self.assertEqual(self.commands, [
            ('v-delete-web-domain', 'clientone', specific, 'no')])
        self.assertEqual(set(domains), {ambiguous})

    def test_native_domain_delete_orders_three_colliding_names(self):
        domains = {name: {} for name in ('a.b.c.example.test', 'axb.c.example.test',
                                         'axbyc.example.test')}

        def listing(username, kind, domain=None):
            self.assertEqual((username, kind), ('clientone', 'web'))
            return dict(domains)

        def runner(*args):
            self.commands.append(args)
            domains.pop(args[2])
            return ''

        with (mock.patch.object(self.service, '_resource', side_effect=listing),
              mock.patch.object(self.service, 'runner', side_effect=runner),
              mock.patch.object(self.service, 'services', return_value={
                  'web': True, 'dns': False, 'mail': False})):
            self.service._prepare_native_domain_deletion('clientone')
        self.assertEqual(self.commands, [
            ('v-delete-web-domain', 'clientone', 'axbyc.example.test', 'no'),
            ('v-delete-web-domain', 'clientone', 'axb.c.example.test', 'no')])
        self.assertEqual(set(domains), {'a.b.c.example.test'})

    def test_native_domain_delete_refuses_unexpected_extra_removal(self):
        domains = {name: {} for name in ('a.b.example.test', 'axb.example.test')}

        def runner(*args):
            self.commands.append(args)
            domains.clear()
            return ''

        with (mock.patch.object(self.service, '_resource', side_effect=lambda *args: dict(domains)),
              mock.patch.object(self.service, 'runner', side_effect=runner),
              mock.patch.object(self.service, 'services', return_value={
                  'web': True, 'dns': False, 'mail': False})):
            with self.assertRaisesRegex(reseller.Refused, 'changed another domain'):
                self.service._prepare_native_domain_deletion('clientone')
        self.assertEqual(self.commands, [
            ('v-delete-web-domain', 'clientone', 'axb.example.test', 'no')])

    def test_remote_backup_fetch_and_restore_require_owned_entry(self):
        backup = 'clientone.2026-12-08_12-00-00.tar'
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user-backups':
                return json.dumps({backup: {'TYPE': 'sftp'}})
            if args[0] == 'v-list-user-backup':
                return json.dumps({backup: {'WEB': 'site.example', 'DNS': '',
                                           'MAIL': '', 'DB': '', 'CRON': '0', 'UDIR': ''}})
            return ''
        self.service.runner = runner
        for customer, filename in (('clienttwo', backup),
                                   ('clientone', 'clienttwo.2026-12-08.tar'),
                                   ('clientone', '../clientone.tar')):
            with self.subTest(customer=customer, filename=filename), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer=customer, kind='backup',
                             operation='fetch', backup=filename)
        self.assertFalse(any(command[0] == 'v-schedule-user-backup-download'
                             for command in self.commands))
        self.request('resellerone', 'resource-change', customer='clientone', kind='backup',
                     operation='fetch', backup=backup)
        self.assertIn(('v-schedule-user-backup-download', 'clientone', backup), self.commands)
        detail = self.request('resellerone', 'resource-list', customer='clientone',
                              kind='backup-detail', backup=backup)
        self.assertEqual(detail['components']['web'], ['site.example'])
        self.request('resellerone', 'resource-change', customer='clientone', kind='backup',
                     operation='restore', backup=backup, confirm=backup)
        self.assertIn(('v-schedule-user-restore', 'clientone', backup), self.commands)

    @unittest.skipUnless(os.name == 'posix', 'POSIX backup directory flags required')
    def test_uncached_remote_backup_tolerates_missing_local_backup_folder(self):
        backup = 'clientone.2026-12-08_12-00-00.tar'
        folder = Path(self.temporary.name) / 'not-yet-created'
        self.assertFalse(self.service._backup_cached('clientone', backup, str(folder)))

    def test_google_backup_must_be_fetched_before_restore(self):
        backup = 'clientone.2026-12-08_12-00-00.tar'
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user-backups':
                return json.dumps({backup: {'TYPE': 'google'}})
            if args[0] == 'v-list-user-backup':
                return json.dumps({backup: {'WEB': 'site.example', 'DNS': '',
                                           'MAIL': '', 'DB': '', 'CRON': '0', 'UDIR': ''}})
            return ''
        self.service.runner = runner
        self.service._backup_cached = lambda *args: False
        detail = self.request('resellerone', 'resource-list', customer='clientone',
                              kind='backup-detail', backup=backup)
        self.assertTrue(detail['fetch_required'])
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='backup',
                         operation='restore', backup=backup, confirm=backup)
        for operation in ('fetch', 'delete'):
            with self.subTest(operation=operation), self.assertRaisesRegex(
                    reseller.Refused, 'legacy Google'):
                self.request('resellerone', 'resource-change', customer='clientone',
                             kind='backup', operation=operation, backup=backup, confirm=backup)
        self.assertFalse(any(command[0] in ('v-schedule-user-backup-download',
                                             'v-delete-user-backup') for command in self.commands))
        self.service._backup_cached = lambda *args: True
        self.request('resellerone', 'resource-change', customer='clientone', kind='backup',
                     operation='restore', backup=backup, confirm=backup)
        self.assertIn(('v-schedule-user-restore', 'clientone', backup), self.commands)

    def test_quick_app_checks_customer_domain_options_and_existing_database(self):
        calls = []
        schema = {'site_name': {'type': 'text', 'default': '', 'choices': []},
                  'password': {'type': 'password', 'default': '', 'choices': []},
                  'php_version': {'type': 'select', 'default': '8.5',
                                  'choices': [{'value': '8.5', 'label': '8.5'}]},
                  'database_create': {'type': 'boolean', 'default': True, 'choices': []},
                  'database_host': {'type': 'select', 'default': 'localhost',
                                    'choices': [{'value': 'localhost', 'label': 'localhost'}]},
                  'database_name': {'type': 'text', 'default': 'quickdb', 'choices': []},
                  'database_user': {'type': 'text', 'default': 'quickuser', 'choices': []},
                  'database_password': {'type': 'password', 'default': '', 'choices': []}}
        def catalog(username, domain, mode, app=None, options=None):
            calls.append((username, domain, mode, app, options))
            return {'ok': True, 'fields': schema, 'clean': True} if mode == 'options' else {'ok': True}
        def web(username, domain):
            if username != 'clientone' or domain != 'site.example':
                raise reseller.Refused('Foreign WEB domain.')
            return {}
        self.service.services = lambda: {'web': True, 'db': True}
        self.service._web_domain = web
        self.service._quick_catalog = catalog
        self.service._quick_root_clean = lambda *args: None
        self.service._resource = lambda username, kind, domain=None: (
            {'clientone_owned': {'TYPE': 'mysql', 'HOST': 'localhost',
                                 'DBUSER': 'clientone_dbuser', 'SUSPENDED': 'no'}}
            if kind == 'db' and (domain is None or domain == 'clientone_owned') else
            (_ for _ in ()).throw(reseller.Refused('Resource does not belong to this customer.')))
        base = dict(kind='quick-app', operation='install', domain='site.example', app='WordPress')
        fields = dict(site_name='Example site', password='long-password-123', php_version='8.5',
                      database_create='true', database_host='localhost',
                      database_name='quickdb', database_user='quickuser')
        for customer, domain in (('clienttwo', 'site.example'), ('clientone', 'foreign.example')):
            with self.subTest(customer=customer, domain=domain), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer=customer, **dict(base, domain=domain),
                             app_options=json.dumps(fields))
        self.assertFalse(any(call[2] == 'install' for call in calls))
        for changed in ({'php_version': '7.0'}, {'password': 'short'},
                        {'site_name': ''}, {'unexpected': 'value'}):
            with self.subTest(changed=changed), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer='clientone', **base,
                             app_options=json.dumps(dict(fields, **changed)))
        self.request('resellerone', 'resource-change', customer='clientone', **base,
                     app_options=json.dumps(fields))
        self.assertEqual(len([call for call in calls if call[2] == 'install']), 1)
        self.service._web_domain = lambda *args: {'CUSTOM_DOCROOT': 'other-domain'}
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', **base,
                         app_options=json.dumps(fields))
        self.service._web_domain = web
        self.assertEqual(len([call for call in calls if call[2] == 'install']), 1)
        existing = dict(fields, database_create='false', database_name='owned',
                        database_user='dbuser', database_password='existing-password-123')
        self.request('resellerone', 'resource-change', customer='clientone', **base,
                     app_options=json.dumps(existing))
        self.assertEqual(len([call for call in calls if call[2] == 'install']), 2)
        for changed in ({'database_name': 'foreign'}, {'database_user': 'foreign'},
                        {'database_password': ''}):
            with self.subTest(changed=changed), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer='clientone', **base,
                             app_options=json.dumps(dict(existing, **changed)))
        self.assertEqual(len([call for call in calls if call[2] == 'install']), 2)

    @unittest.skipUnless(os.name == 'posix', 'Directory handles require Linux')
    def test_quick_install_checks_all_entries_without_following_links(self):
        home = Path(self.temporary.name) / 'quick-home'
        webroot = home / 'web/site.example/public_html'
        webroot.mkdir(parents=True)
        (webroot / 'index.html').write_text('default')
        (webroot / 'robots.txt').write_text('default')
        account = types.SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
        def file_context(*_):
            return 'clientone', account, os.open(home, os.O_PATH | os.O_DIRECTORY)
        with mock.patch.object(self.service, '_file_context', side_effect=file_context):
            self.service._quick_root_clean('resellerone', 'clientone', 'site.example')
            for number in range(201):
                (webroot / f'extra-{number:03d}').write_text('data')
            with self.assertRaisesRegex(reseller.Refused, 'contains files'):
                self.service._quick_root_clean('resellerone', 'clientone', 'site.example')
            for number in range(201):
                (webroot / f'extra-{number:03d}').unlink()
            (webroot / 'index.html').unlink()
            (webroot / 'index.html').symlink_to(home / 'outside')
            with self.assertRaisesRegex(reseller.Refused, 'contains files'):
                self.service._quick_root_clean('resellerone', 'clientone', 'site.example')

    def test_mail_dns_help_uses_owned_domain_and_native_dkim(self):
        state = {'dkim': 'yes'}
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-mail-domains':
                return json.dumps({'site.example': {'DKIM': state['dkim']}})
            if args[0] == 'v-list-mail-domain':
                return json.dumps({'site.example': {'DKIM': state['dkim'],
                                                    'DKIM_SELECTOR': 'mail'}})
            if args[0] == 'v-list-user-ips':
                return json.dumps({'192.0.2.10': {'NAT': '203.0.113.7'}})
            if args[0] == 'v-list-sys-config':
                return json.dumps({'config': {'WEBMAIL_SYSTEM': 'roundcube',
                                              'WEBMAIL_ALIAS': 'webmail'}})
            if args[0] == 'v-list-mail-domain-dkim-dns':
                return json.dumps({'mail._domainkey': {'TXT': "'v=DKIM1; k=rsa; p=QUJDRA=='"}})
            return ''
        self.service.runner = runner
        for customer, domain in (('clienttwo', 'site.example'),
                                 ('clientone', 'foreign.example')):
            with self.subTest(customer=customer, domain=domain), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-list', customer=customer,
                             kind='mail-dns', domain=domain)
        self.assertFalse(any(command[0] == 'v-list-mail-domain-dkim-dns' for command in self.commands))
        response = self.request('resellerone', 'resource-list', customer='clientone',
                                kind='mail-dns', domain='site.example')
        records = response['records']
        self.assertEqual([(item['name'], item['type']) for item in records],
                         [('mail.site.example', 'A'), ('webmail.site.example', 'A'),
                          ('site.example', 'MX'), ('site.example', 'TXT'),
                          ('_dmarc.site.example', 'TXT'),
                          ('mail._domainkey.site.example', 'TXT')])
        self.assertEqual(records[0]['value'], '203.0.113.7')
        self.assertEqual(records[3]['value'], 'v=spf1 a mx ip4:203.0.113.7 -all')
        self.assertEqual(records[-1]['value'], 'v=DKIM1; k=rsa; p=QUJDRA==')
        state['dkim'] = 'no'
        response = self.request('resellerone', 'resource-list', customer='clientone',
                                kind='mail-dns', domain='site.example')
        self.assertFalse(any('_domainkey' in item['name'] for item in response['records']))

    def test_mail_dns_help_follows_native_web_ip_or_dedicated_default(self):
        (self.service.hestia / 'conf').mkdir()
        (self.service.hestia / 'conf/hestia.conf').write_text("WEB_SYSTEM='nginx'\n")
        web_ip = {'value': None}
        def runner(*args):
            if args[0] == 'v-list-mail-domains':
                return json.dumps({'site.example': {'DKIM': 'no'}})
            if args[0] == 'v-list-mail-domain':
                return json.dumps({'site.example': {'DKIM': 'no'}})
            if args[0] == 'v-list-web-domains':
                return json.dumps({'site.example': ({'IP': '', 'IP6': '2001:db8::20'}
                                                    if web_ip['value'] == 'ipv6' else
                                                    {'IP': web_ip['value']})}
                                  if web_ip['value'] else {})
            if args[0] == 'v-list-user-ips':
                return json.dumps({
                    '192.0.2.10': {'OWNER': 'admin', 'STATUS': 'shared',
                                   'NAT': '203.0.113.7'},
                    '192.0.2.20': {'OWNER': 'clientone', 'STATUS': 'dedicated',
                                   'NAT': '203.0.113.20'},
                    '2001:db8::20': {'OWNER': 'clientone', 'STATUS': 'dedicated',
                                     'NAT': ''},
                })
            if args[0] == 'v-list-sys-config':
                return json.dumps({'config': {}})
            return ''
        self.service.runner = runner

        def guidance():
            return self.request('resellerone', 'resource-list', customer='clientone',
                                kind='mail-dns', domain='site.example')['records']

        self.assertEqual(guidance()[0]['value'], '203.0.113.20')
        web_ip['value'] = '192.0.2.10'
        self.assertEqual(guidance()[0]['value'], '203.0.113.7')
        web_ip['value'] = '203.0.113.7'
        self.assertEqual(guidance()[0]['value'], '203.0.113.7')
        web_ip['value'] = 'ipv6'
        self.assertEqual((guidance()[0]['type'], guidance()[0]['value']),
                         ('AAAA', '2001:db8::20'))
        web_ip['value'] = '198.51.100.99'
        with self.assertRaisesRegex(reseller.Refused, 'Related WEB domain IP'):
            guidance()

    def test_backup_exclusions_validate_ownership_and_native_file(self):
        saved = []
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user-backup-exclusions':
                return json.dumps({'WEB': {'site.example': 'public_html/cache,public_html/tmp'},
                                   'DNS': {}, 'MAIL': {'site.example': 'info,support'},
                                   'DB': {}, 'CRON': {}, 'USER': {}})
            if args[0] in ('v-list-web-domains', 'v-list-dns-domains', 'v-list-mail-domains'):
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-databases':
                return json.dumps({'clientone_db': {}})
            if args[0] == 'v-update-user-backup-exclusions':
                saved.append((args[1], Path(args[2]).read_text()))
            return ''
        self.service.runner = runner
        read = self.request('resellerone', 'resource-list', customer='clientone',
                            kind='backup-exclusions')
        self.assertEqual(read['exclusions']['web'],
                         ['site.example:public_html/cache:public_html/tmp'])
        self.assertEqual(read['exclusions']['mail'], ['site.example:info:support'])
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-list', customer='clienttwo',
                         kind='backup-exclusions')
        base = dict(customer='clientone', kind='backup', operation='exclusions',
                    exclude_web='site.example:public_html/cache:public_html/tmp',
                    exclude_dns='site.example',
                    exclude_mail='site.example:info:support', exclude_db='clientone_db',
                    exclude_cron='*', exclude_user='logs,documents/old')
        for field, value in (('exclude_web', 'foreign.example'),
                             ('exclude_web', 'site.example:public_html/cache:'),
                             ('exclude_web', 'site.example:public_html/cache,site.example:public_html/tmp'),
                             ('exclude_dns', 'foreign.example'),
                             ('exclude_mail', 'site.example:bad;touch /tmp/foo'),
                             ('exclude_mail', 'site.example:info+unsafe'),
                             ('exclude_db', 'other_db'),
                             ('exclude_cron', '1'),
                             ('exclude_user', '../etc'),
                             ('exclude_user', "logs'\nBAD='yes")):
            with self.subTest(field=field, value=value), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', **(base | {field: value}))
        self.assertEqual(saved, [])
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', **(base | {'customer': 'clienttwo'}))
        self.request('resellerone', 'resource-change', **base)
        self.assertEqual(saved[0][0], 'clientone')
        self.assertIn("WEB='site.example:public_html/cache:public_html/tmp'\n", saved[0][1])
        self.assertIn("MAIL='site.example:info:support'\n", saved[0][1])
        self.assertIn("CRON='*'\n", saved[0][1])
        self.assertIn("USER='logs,documents/old'\n", saved[0][1])
        self.assertEqual(len(saved), 1)

    def test_customer_feeds_enforce_ownership_and_filter_fields(self):
        fixtures = {
            'v-list-user-stats': {'2026-12': {'U_DISK': '12', 'PACKAGE': 'basic',
                                              'PRIVATE': 'hidden'}},
            'v-list-user-log': {'1': {'DATE': '2026-12-08', 'MESSAGE': 'Changed WEB',
                                       'PRIVATE': 'hidden'}},
            'v-list-user-auth-log': {'1': {'IP': '192.0.2.1', 'STATUS': 'success',
                                            'SESSION': 'secret'}},
            'v-list-user-notifications': {'1': {'TOPIC': 'Backup', 'NOTICE': '<b>Done</b>',
                                                 'PRIVATE': 'hidden'}},
        }
        def runner(*args):
            self.commands.append(args)
            return json.dumps(fixtures[args[0]])
        self.service.runner = runner
        for kind, command in (('stats', 'v-list-user-stats'),
                              ('history', 'v-list-user-log'),
                              ('logins', 'v-list-user-auth-log'),
                              ('notifications', 'v-list-user-notifications')):
            with self.subTest(kind=kind):
                with self.assertRaises(reseller.Refused):
                    self.request('resellerone', 'resource-list', customer='clienttwo', kind=kind)
                result = self.request('resellerone', 'resource-list',
                                      customer='clientone', kind=kind)
                self.assertEqual(result['kind'], kind)
                self.assertNotIn('PRIVATE', next(iter(result['rows'].values())))
                self.assertEqual(self.commands[-1], (command, 'clientone', 'json'))
        self.assertNotIn('SESSION', next(iter(self.request(
            'resellerone', 'resource-list', customer='clientone',
            kind='logins')['rows'].values())))

    def test_malformed_native_log_json_uses_owned_logs_without_session_data(self):
        account = self.service.hestia / 'data/users/clientone'
        account.mkdir(parents=True)
        (account / 'auth.log').write_text(
            "DATE='2026-12-08' TIME='12:00:00' IP='192.0.2.1' ACTION='login' "
            "STATUS='success' USER_AGENT='Browser\\Name' SESSION='private-session' "
            "ACTIVE='yes'\n", encoding='utf-8')
        (account / 'history.log').write_text(
            "ID='7' DATE='2026-12-08' TIME='12:01:00' LEVEL='OK' "
            "CATEGORY='web' MESSAGE='Changed \\path'\n", encoding='utf-8')
        def malformed(*args):
            self.commands.append(args)
            return '{bad json'
        self.service.runner = malformed
        logins = self.request('resellerone', 'resource-list', customer='clientone', kind='logins')
        history = self.request('resellerone', 'resource-list', customer='clientone', kind='history')
        self.assertEqual(logins['rows']['1']['USER_AGENT'], 'Browser\\Name')
        self.assertNotIn('SESSION', logins['rows']['1'])
        self.assertEqual(history['rows']['7']['MESSAGE'], 'Changed \\path')
        with self.assertRaises(reseller.Refused):
            self.request('resellertwo', 'resource-list', customer='clientone', kind='logins')
        self.assertEqual(len(self.commands), 2)

    def test_malformed_native_log_fallback_rejects_linked_or_invalid_data(self):
        account = self.service.hestia / 'data/users/clientone'
        account.mkdir(parents=True)
        log = account / 'auth.log'
        foreign = Path(self.temporary.name) / 'foreign.log'
        foreign.write_text("DATE='2026-12-08'\n", encoding='utf-8')
        log.symlink_to(foreign)
        self.service.runner = lambda *args: '{bad json'
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-list', customer='clientone', kind='logins')
        log.unlink()
        log.write_text("DATE='2026-12-08' SESSION='secret'\n", encoding='utf-8')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-list', customer='clientone', kind='logins')

    def test_customer_feed_pages_keep_old_notifications_actionable(self):
        notices = {str(number): {'TOPIC': 'Notice ' + str(number), 'ACK': 'no'}
                   for number in range(1, 402)}
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user-notifications':
                return json.dumps(notices)
            if args[0] == 'v-acknowledge-user-notification':
                notices[args[2]]['ACK'] = 'yes'
            return ''
        self.service.runner = runner
        current = self.request('resellerone', 'resource-list',
                               customer='clientone', kind='notifications', page=0)
        self.assertEqual((current['total'], current['page_size'], current['page']), (401, 100, 0))
        self.assertEqual(list(current['rows']), [str(number) for number in range(302, 402)])
        oldest = self.request('resellerone', 'resource-list',
                              customer='clientone', kind='notifications', page=4)
        self.assertEqual(list(oldest['rows']), ['1'])
        beyond = self.request('resellerone', 'resource-list',
                              customer='clientone', kind='notifications', page=99)
        self.assertEqual((beyond['page'], list(beyond['rows'])), (4, ['1']))
        with self.assertRaises(reseller.Refused):
            self.request('resellertwo', 'resource-list',
                         customer='clientone', kind='notifications', page=0)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-list',
                         customer='clientone', kind='notifications', page='1')
        self.request('resellerone', 'resource-change', customer='clientone',
                     kind='notification', operation='ack', notification_id='1')
        self.assertEqual(notices['1']['ACK'], 'yes')

    def test_notification_changes_require_current_customer_membership(self):
        notices = {'1': {'TOPIC': 'First', 'ACK': 'no'},
                   '2': {'TOPIC': 'Second', 'ACK': 'no'}}
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user-notifications':
                return json.dumps(notices)
            if args[0] == 'v-acknowledge-user-notification':
                notices[args[2]]['ACK'] = 'yes'
            if args[0] == 'v-delete-user-notification':
                del notices[args[2]]
            return ''
        self.service.runner = runner
        for customer, notification_id in (('clienttwo', '1'), ('clientone', '3'),
                                          ('clientone', 'all'), ('clientone', '1;id')):
            with self.subTest(customer=customer, notification_id=notification_id), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer=customer,
                             kind='notification', operation='ack', notification_id=notification_id)
        self.assertFalse(any(command[0] == 'v-acknowledge-user-notification'
                             for command in self.commands))
        self.request('resellerone', 'resource-change', customer='clientone',
                     kind='notification', operation='ack', notification_id='1')
        self.assertEqual(notices['1']['ACK'], 'yes')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone',
                         kind='notification', operation='delete', notification_id='2',
                         confirm='wrong')
        self.request('resellerone', 'resource-change', customer='clientone',
                     kind='notification', operation='delete', notification_id='2',
                     confirm='2')
        self.assertNotIn('2', notices)

    def test_web_alias_and_redirect_validate_domain_and_target(self):
        web_templates_allowed = {'value': 'yes'}
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user-ips':
                return json.dumps({'192.0.2.10': {'STATUS': 'shared', 'NAT': ''}})
            if args[0] == 'v-list-web-domains':
                return json.dumps({'site.example': {'ALIAS': 'www.site.example'},
                                   'sibling.example': {}})
            if args[0] == 'v-list-web-domain':
                return json.dumps({'site.example': {'ALIAS': 'www.site.example', 'REDIRECT': '',
                                                    'PROXY': 'default', 'PROXY_EXT': 'jpg,css'}})
            if args[0] == 'v-list-sys-config':
                return json.dumps({'config': {'STATS_SYSTEM': 'awstats',
                                              'POLICY_USER_EDIT_WEB_TEMPLATES': web_templates_allowed['value']}})
            if args[0] == 'v-list-web-templates':
                return json.dumps(['default'])
            if args[0] == 'v-list-web-templates-backend':
                return json.dumps(['default', 'no-php'])
            if args[0] == 'v-list-web-templates-proxy':
                return json.dumps(['default', 'hosting'])
            if args[0] == 'v-list-web-domain-accesslog':
                return 'GET / HTTP/1.1\n'
            return ''
        self.service.runner = runner
        for operation, extra in (
            ('alias-delete', {'alias': 'other.example', 'confirm': 'other.example'}),
            ('redirect-add', {'redirect': 'https://other.example/;return 200', 'http_code': '301'}),
            ('redirect-add', {'redirect': 'https://other.example/path', 'http_code': '999'}),
        ):
            with self.subTest(operation=operation, extra=extra), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                             operation=operation, domain='site.example', **extra)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clienttwo', kind='web',
                         operation='alias-add', domain='site.example', alias='new.example')
        self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                     operation='alias-add', domain='site.example', alias='new.example')
        self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                     operation='alias-delete', domain='site.example', alias='www.site.example',
                     confirm='www.site.example')
        self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                     operation='redirect-add', domain='site.example',
                     redirect='https://other.example/path', http_code='301')
        self.assertIn(('v-add-web-domain-alias', 'clientone', 'site.example', 'new.example', 'yes'), self.commands)
        self.assertIn(('v-delete-web-domain-alias', 'clientone', 'site.example', 'www.site.example', 'yes'), self.commands)
        self.assertIn(('v-add-web-domain-redirect', 'clientone', 'site.example',
                       'https://other.example/path', '301', 'yes'), self.commands)
        details = self.request('resellerone', 'resource-list', customer='clientone',
                               kind='web-domain', domain='site.example')
        self.assertEqual(details['item']['ALIAS'], 'www.site.example')
        self.assertEqual(details['target_domains'], ['sibling.example', 'site.example'])
        for target, directory in (('other.example', 'app'), ('sibling.example', '../secret'),
                                  ('sibling.example', 'app;bad'), ('site.example', '')):
            with self.subTest(target=target, directory=directory), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                             operation='docroot-change', domain='site.example',
                             target_domain=target, subdirectory=directory)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clienttwo', kind='web',
                         operation='docroot-change', domain='site.example',
                         target_domain='sibling.example', subdirectory='app')
        self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                     operation='docroot-change', domain='site.example',
                     target_domain='sibling.example', subdirectory='app/public')
        self.assertIn(('v-change-web-domain-docroot', 'clientone', 'site.example',
                       'sibling.example', 'app/public', 'yes'), self.commands)
        self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                     operation='docroot-reset', domain='site.example')
        self.assertIn(('v-change-web-domain-docroot', 'clientone', 'site.example', 'default'),
                      self.commands)
        self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                     operation='template-backend', domain='site.example', template='no-php')
        self.assertIn(('v-change-web-domain-backend-tpl', 'clientone', 'site.example', 'no-php'), self.commands)
        with mock.patch.object(self.service, 'services', return_value={'proxy': True}):
            self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                         operation='template-proxy', domain='site.example', template='hosting')
        self.assertIn(('v-change-web-domain-proxy-tpl', 'clientone', 'site.example', 'hosting', 'jpg,css'),
                      self.commands)
        web_templates_allowed['value'] = 'no'
        self.assertFalse(self.request('resellerone', 'resource-list', customer='clientone',
                                      kind='web-domain', domain='site.example')['templates_editable'])
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                         operation='template-backend', domain='site.example', template='no-php')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                         operation='template-backend', domain='site.example', template='unavailable')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-list', customer='clienttwo',
                         kind='web-domain', domain='site.example')
        self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                     operation='stats-enable', domain='site.example')
        self.assertIn(('v-add-web-domain-stats', 'clientone', 'site.example', 'awstats'), self.commands)
        logs = self.request('resellerone', 'resource-list', customer='clientone',
                            kind='web-logs', domain='site.example', log_type='access')
        self.assertEqual(logs['lines'], ['GET / HTTP/1.1'])
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-list', customer='clienttwo',
                         kind='web-logs', domain='site.example', log_type='access')

    def test_web_statistics_auth_requires_owned_enabled_domain(self):
        state = {'STATS': 'awstats', 'STATS_USER': ''}

        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-user-ips':
                return json.dumps({'192.0.2.10': {'STATUS': 'shared', 'NAT': ''}})
            if args[0] == 'v-list-web-domains':
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-web-domain':
                return json.dumps({'site.example': state})
            if args[0] == 'v-list-sys-config':
                return json.dumps({'config': {}})
            return ''

        self.service.runner = runner
        self.service._run_with_password = lambda command, *args, password: self.commands.append(
            (command, *args, 'secret-file'))
        change = dict(customer='clientone', kind='web', domain='site.example')
        for invalid in ('bad:name', '../bad', 'bad user'):
            with self.subTest(invalid=invalid), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', operation='stats-auth-set',
                             stats_user=invalid, password='long-password-123', **change)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', operation='stats-auth-set',
                         stats_user='reports', password='short', **change)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', operation='stats-auth-set',
                         customer='clienttwo', kind='web', domain='site.example',
                         stats_user='reports', password='long-password-123')
        state['STATS'] = ''
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', operation='stats-auth-set',
                         stats_user='reports', password='long-password-123', **change)
        state['STATS'] = 'awstats'
        self.request('resellerone', 'resource-change', operation='stats-auth-set',
                     stats_user='reports', password='long-password-123', **change)
        self.assertIn(('v-add-web-domain-stats-user', 'clientone', 'site.example',
                       'reports', 'secret-file'), self.commands)
        state['STATS_USER'] = 'reports'
        details = self.request('resellerone', 'resource-list', customer='clientone',
                               kind='web-domain', domain='site.example')
        self.assertEqual(details['item']['STATS_USER'], 'reports')
        self.request('resellerone', 'resource-change', operation='stats-auth-disable', **change)
        self.assertIn(('v-delete-web-domain-stats-user', 'clientone', 'site.example'),
                      self.commands)
        self.commands.clear()
        self.request('resellerone', 'resource-change', operation='stats-disable', **change)
        self.assertEqual(self.commands[-2:], [
            ('v-delete-web-domain-stats-user', 'clientone', 'site.example'),
            ('v-delete-web-domain-stats', 'clientone', 'site.example')])

    def test_web_proxy_controls_require_policy_and_owned_domain(self):
        state = {'PROXY': '', 'PROXY_EXT': ''}
        policy = {'value': 'yes'}

        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-web-domains':
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-web-domain':
                return json.dumps({'site.example': state})
            if args[0] == 'v-list-sys-config':
                return json.dumps({'config': {'POLICY_USER_EDIT_WEB_TEMPLATES': policy['value']}})
            if args[0] == 'v-list-web-templates-proxy':
                return json.dumps(['default', 'caching'])
            return ''

        self.service.runner = runner
        change = dict(customer='clientone', kind='web', domain='site.example')
        with mock.patch.object(self.service, 'services', return_value={'proxy': True}):
            for extensions in ('jpg;rm', 'jpg,,css', 'jpg,jpg', '.php', 'tar..gz'):
                with self.subTest(extensions=extensions), self.assertRaises(reseller.Refused):
                    self.request('resellerone', 'resource-change', operation='proxy-enable',
                                 template='default', proxy_extensions=extensions, **change)
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', operation='proxy-enable',
                             template='unknown', proxy_extensions='jpg', **change)
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', operation='proxy-enable',
                             customer='clienttwo', kind='web', domain='site.example',
                             template='default', proxy_extensions='jpg')
            policy['value'] = 'no'
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', operation='proxy-enable',
                             template='default', proxy_extensions='jpg', **change)
            policy['value'] = 'yes'
            self.request('resellerone', 'resource-change', operation='proxy-enable',
                         template='default', proxy_extensions='jpg, css', **change)
            self.assertIn(('v-add-web-domain-proxy', 'clientone', 'site.example',
                           'default', 'jpg,css'), self.commands)
            state.update(PROXY='default', PROXY_EXT='jpg,css')
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', operation='proxy-settings',
                             template='default', proxy_extensions='jpg,css', **change)
            self.request('resellerone', 'resource-change', operation='proxy-settings',
                         template='caching', proxy_extensions='jpg,tar.gz,webmanifest', **change)
            self.assertIn(('v-change-web-domain-proxy-tpl', 'clientone', 'site.example',
                           'caching', 'jpg,tar.gz,webmanifest'), self.commands)
            state.update(PROXY='caching', PROXY_EXT='jpg,tar.gz,webmanifest')
            policy['value'] = 'no'
            self.request('resellerone', 'resource-change', operation='cache-purge', **change)
            self.assertIn(('v-purge-nginx-cache', 'clientone', 'site.example', 'no'),
                          self.commands)
            with self.assertRaises(reseller.Refused):
                self.request('resellertwo', 'resource-change', operation='cache-purge', **change)
            policy['value'] = 'yes'
            self.request('resellerone', 'resource-change', operation='proxy-disable', **change)
            self.assertIn(('v-delete-web-domain-proxy', 'clientone', 'site.example'),
                          self.commands)
            state.update(PROXY='', PROXY_EXT='')
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', operation='cache-purge', **change)
            state['FASTCGI_CACHE'] = 'yes'
            self.request('resellerone', 'resource-change', operation='cache-purge', **change)

    def test_web_ip_change_preflights_owned_resources_and_nat(self):
        state = {'IP': '192.0.2.10', 'ALIAS': 'alias.example', 'SUSPENDED': 'no'}
        dns = {'site.example': {'IP': '192.0.2.10', 'SUSPENDED': 'no'},
               'alias.example': {'IP': '192.0.2.10', 'SUSPENDED': 'no'}}

        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-change-web-domain-ip':
                state['IP'] = args[3]
            if args[0] == 'v-change-dns-domain-ip':
                dns[args[2]]['IP'] = args[3]
            if args[0] == 'v-list-web-domains':
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-web-domain':
                return json.dumps({'site.example': state})
            if args[0] == 'v-list-dns-domain':
                return json.dumps({args[2]: dns[args[2]]})
            if args[0] == 'v-list-user-ips':
                return json.dumps({'192.0.2.10': {'STATUS': 'shared', 'NAT': ''},
                                   '192.0.2.22': {'STATUS': 'shared',
                                                   'NAT': '198.51.100.22'}})
            if args[0] == 'v-list-dns-domains':
                return json.dumps(dns)
            if args[0] == 'v-list-mail-domains':
                return json.dumps({'site.example': {'SUSPENDED': 'no'}})
            return ''

        self.service.runner = runner
        change = dict(customer='clientone', kind='web', operation='ip-change',
                      domain='site.example')
        with mock.patch.object(self.service, 'services', return_value={'dns': True, 'mail': True}):
            for ip in ('192.0.2.10', '192.0.2.99', ['192.0.2.22']):
                with self.subTest(ip=ip), self.assertRaises(reseller.Refused):
                    self.request('resellerone', 'resource-change', ip=ip, **change)
            state['IP'] = '198.51.100.22'
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', ip='192.0.2.22', **change)
            state['IP'] = '192.0.2.10'
            with self.assertRaises(reseller.Refused):
                self.request('resellertwo', 'resource-change', ip='192.0.2.22', **change)
            dns['site.example']['SUSPENDED'] = 'yes'
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', ip='192.0.2.22', **change)
            dns['site.example']['SUSPENDED'] = 'no'
            self.assertFalse(any(args[0].startswith('v-change-') for args in self.commands))
            self.request('resellerone', 'resource-change', ip='192.0.2.22', **change)
            changes = [args for args in self.commands
                       if args[0] in ('v-change-web-domain-ip',
                                      'v-change-dns-domain-ip', 'v-rebuild-mail-domain')]
            self.assertEqual(changes, [
                ('v-change-web-domain-ip', 'clientone', 'site.example', '192.0.2.22'),
                ('v-change-dns-domain-ip', 'clientone', 'site.example', '198.51.100.22'),
                ('v-change-dns-domain-ip', 'clientone', 'alias.example', '198.51.100.22'),
                ('v-rebuild-mail-domain', 'clientone', 'site.example')])
            self.assertFalse(self.service.db.execute('SELECT 1 FROM web_ip_changes').fetchone())

    def test_interrupted_web_ip_change_resumes_only_incomplete_steps(self):
        state = {'IP': '192.0.2.10', 'ALIAS': 'alias.example', 'SUSPENDED': 'no'}
        dns = {'site.example': {'IP': '192.0.2.10', 'SUSPENDED': 'no'},
               'alias.example': {'IP': '192.0.2.10', 'SUSPENDED': 'no'}}
        fail_alias = {'value': True}
        fail_mail = {'value': False}

        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-change-web-domain-ip':
                state['IP'] = args[3]
            if args[0] == 'v-change-dns-domain-ip':
                if args[2] == 'alias.example' and fail_alias['value']:
                    fail_alias['value'] = False
                    raise reseller.Refused('Simulated native DNS failure.')
                dns[args[2]]['IP'] = args[3]
            if args[0] == 'v-rebuild-mail-domain' and fail_mail['value']:
                fail_mail['value'] = False
                raise reseller.Refused('Simulated native MAIL rebuild failure.')
            if args[0] == 'v-list-web-domains':
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-web-domain':
                return json.dumps({'site.example': state})
            if args[0] == 'v-list-user-ips':
                return json.dumps({'192.0.2.10': {'STATUS': 'shared', 'NAT': ''},
                                   '192.0.2.22': {'STATUS': 'shared', 'NAT': '198.51.100.22'}})
            if args[0] == 'v-list-dns-domains':
                return json.dumps(dns)
            if args[0] == 'v-list-dns-domain':
                return json.dumps({args[2]: dns[args[2]]})
            if args[0] == 'v-list-mail-domains':
                return json.dumps({'site.example': {'SUSPENDED': 'no'}})
            return ''

        self.service.runner = runner
        with mock.patch.object(self.service, 'services', return_value={'dns': True, 'mail': True}):
            with self.assertRaisesRegex(reseller.Refused, 'needs recovery'):
                self.request('resellerone', 'resource-change', customer='clientone',
                             kind='web', operation='ip-change', domain='site.example',
                             ip='192.0.2.22')
            pending = self.service.db.execute('SELECT * FROM web_ip_changes WHERE customer=?',
                                              ('clientone',)).fetchone()
            self.assertEqual(pending['status'], 'failed')
            self.assertEqual(state['IP'], '192.0.2.22')
            self.assertEqual(dns['site.example']['IP'], '198.51.100.22')
            self.assertEqual(dns['alias.example']['IP'], '192.0.2.10')
            self.assertEqual(self.request('resellerone', 'inventory')['customers'][0]['status'],
                             'web_ip_pending')
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-list', customer='clientone', kind='web')
            with self.assertRaisesRegex(reseller.Refused, 'does not belong'):
                self.request('resellertwo', 'resource-list', customer='clientone', kind='web')
            with self.assertRaises(reseller.Refused):
                self.request('resellertwo', 'recover-web-ip', customer='clientone',
                             confirm='site.example')
            with self.assertRaises(reseller.Refused):
                self.request('resellerone', 'recover-web-ip', customer='clientone',
                             confirm='wrong.example')
            self.request('resellerone', 'recover-web-ip', customer='clientone',
                         confirm='site.example')
            self.assertFalse(self.service.db.execute('SELECT 1 FROM web_ip_changes').fetchone())
            self.assertEqual(dns['alias.example']['IP'], '198.51.100.22')
            self.assertEqual(sum(call[0] == 'v-change-web-domain-ip' for call in self.commands), 1)
            self.assertEqual(sum(call[0] == 'v-rebuild-mail-domain' for call in self.commands), 1)
            fail_mail['value'] = True
            with self.assertRaisesRegex(reseller.Refused, 'needs recovery'):
                self.request('resellerone', 'resource-change', customer='clientone',
                             kind='web', operation='ip-change', domain='site.example',
                             ip='192.0.2.10')
            pending = self.service.db.execute('SELECT status FROM web_ip_changes WHERE customer=?',
                                              ('clientone',)).fetchone()
            self.assertEqual(pending['status'], 'failed')
            self.assertEqual(state['IP'], '192.0.2.10')
            self.assertEqual(dns['site.example']['IP'], '192.0.2.10')
            self.assertEqual(dns['alias.example']['IP'], '192.0.2.10')
            with self.assertRaises(reseller.Refused):
                self.request('resellertwo', 'recover-web-ip', customer='clientone',
                             confirm='site.example')
            self.request('resellerone', 'recover-web-ip', customer='clientone',
                         confirm='site.example')
            self.assertFalse(self.service.db.execute('SELECT 1 FROM web_ip_changes').fetchone())
            self.assertEqual(sum(call[0] == 'v-change-web-domain-ip' for call in self.commands), 2)
            self.assertEqual(sum(call[0] == 'v-rebuild-mail-domain' for call in self.commands), 3)

    def test_ftp_account_changes_require_domain_membership(self):
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-web-domains':
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-web-domain':
                return json.dumps({'site.example': {'FTP_USER': 'clientone_existing'}})
            return ''
        self.service.runner = runner
        self.service._run_with_password = lambda command, *args, password, trailing=(): self.commands.append(
            (command, *args, 'secret-file', *trailing))
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clienttwo', kind='web',
                         operation='ftp-add', domain='site.example', ftp_suffix='new', password='long-password-123')
        for account in ('clientone_other', 'clienttwo_existing'):
            with self.subTest(account=account), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                             operation='ftp-delete', domain='site.example', ftp_user=account,
                             confirm=account)
        self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                     operation='ftp-add', domain='site.example', ftp_suffix='new',
                     password='long-password-123')
        before = len(self.commands)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                         operation='ftp-add', domain='site.example', ftp_suffix='invalid',
                         password='long-password-123', ftp_path='/public_html/../private')
        self.assertFalse(any(command[0] == 'v-add-web-domain-ftp'
                             for command in self.commands[before:]))
        with mock.patch.object(self.service, '_ftp_path', return_value='/public_html/assets'):
            self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                         operation='ftp-add', domain='site.example', ftp_suffix='scoped',
                         password='long-password-123', ftp_path='/public_html/assets')
        self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                     operation='ftp-password', domain='site.example', ftp_user='clientone_existing',
                     password='long-password-456')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                         operation='ftp-path', domain='site.example', ftp_user='clientone_existing',
                         ftp_path='/public_html/../private')
        with mock.patch.object(self.service, '_ftp_path', return_value='/public_html/assets'):
            self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                         operation='ftp-path', domain='site.example', ftp_user='clientone_existing',
                         ftp_path='/public_html/assets')
        self.request('resellerone', 'resource-change', customer='clientone', kind='web',
                     operation='ftp-delete', domain='site.example', ftp_user='clientone_existing',
                     confirm='clientone_existing')
        self.assertIn(('v-add-web-domain-ftp', 'clientone', 'site.example', 'new', 'secret-file'), self.commands)
        self.assertIn(('v-add-web-domain-ftp', 'clientone', 'site.example', 'scoped',
                       'secret-file', '/public_html/assets'), self.commands)
        self.assertIn(('v-change-web-domain-ftp-password', 'clientone', 'site.example',
                       'clientone_existing', 'secret-file'), self.commands)
        self.assertIn(('v-change-web-domain-ftp-path', 'clientone', 'site.example',
                       'clientone_existing', '/public_html/assets'), self.commands)
        self.assertIn(('v-delete-web-domain-ftp', 'clientone', 'site.example', 'clientone_existing'), self.commands)

    def test_database_changes_require_owned_database(self):
        state = {'suspended': 'no'}
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-databases':
                return json.dumps({'clientone_site': {'DBUSER': 'clientone_db',
                                                      'SUSPENDED': state['suspended']}})
            return ''
        self.service.runner = runner
        self.service._run_with_password = lambda command, *args, password: self.commands.append(
            (command, *args, 'secret-file'))
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clienttwo', kind='db',
                         operation='password', database='clientone_site', password='long-password-123')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='db',
                         operation='password', database='clientone_other', password='long-password-123')
        self.request('resellerone', 'resource-change', customer='clientone', kind='db',
                     operation='password', database='clientone_site', password='long-password-123')
        self.request('resellerone', 'resource-change', customer='clientone', kind='db',
                     operation='change-user', database='clientone_site', dbuser='newdb',
                     password='long-password-123')
        self.request('resellerone', 'resource-change', customer='clientone', kind='db',
                     operation='change-user', database='clientone_site', dbuser='otherdb')
        before = len(self.commands)
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone', kind='db',
                         operation='change-user', database='clientone_site', dbuser='invaliddb',
                         password='short')
        self.assertEqual(self.commands[before:], [('v-list-databases', 'clientone', 'json')])
        self.request('resellerone', 'resource-change', customer='clientone', kind='db',
                     operation='suspend', database='clientone_site')
        state['suspended'] = 'yes'
        self.request('resellerone', 'resource-change', customer='clientone', kind='db',
                     operation='unsuspend', database='clientone_site')
        self.assertIn(('v-change-database-password', 'clientone', 'clientone_site', 'secret-file'), self.commands)
        self.assertIn(('v-change-database-user', 'clientone', 'clientone_site', 'newdb', 'secret-file'), self.commands)
        self.assertIn(('v-change-database-user', 'clientone', 'clientone_site', 'otherdb'), self.commands)
        self.assertIn(('v-suspend-database', 'clientone', 'clientone_site'), self.commands)
        self.assertIn(('v-unsuspend-database', 'clientone', 'clientone_site'), self.commands)

    def test_database_creation_uses_only_enabled_live_hosts_and_charsets(self):
        secret_paths = []
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-sys-config':
                return json.dumps({'config': {'DB_SYSTEM': 'mysql,pgsql'}})
            if args[0] == 'v-list-database-hosts':
                return json.dumps([
                    {'TYPE': 'mysql', 'HOST': 'localhost', 'SUSPENDED': 'no'},
                    {'TYPE': 'pgsql', 'HOST': 'pg.example.test', 'SUSPENDED': 'no'},
                    {'TYPE': 'mysql', 'HOST': 'old.example.test', 'SUSPENDED': 'yes'},
                    {'TYPE': 'sqlite', 'HOST': 'other.example.test', 'SUSPENDED': 'no'},
                    {'TYPE': 'mysql', 'HOST': "bad'host", 'SUSPENDED': 'no'},
                ])
            if args[0] == 'v-list-databases':
                return '{}'
            if args[0] == 'v-add-database':
                secret_paths.append(args[4])
                self.assertTrue(Path(args[4]).is_file())
            return ''
        self.service.runner = runner
        def secret(password):
            path = Path(self.temporary.name) / ('database-secret-' + str(len(secret_paths)))
            path.write_text(password)
            return str(path)
        self.service._secret = secret
        result = self.request('resellerone', 'resource-list', customer='clientone', kind='db')
        self.assertEqual([row['value'] for row in result['targets']],
                         ['mysql|localhost', 'pgsql|pg.example.test'])
        base = dict(customer='clientone', kind='db', operation='add', database='site',
                    dbuser='site', password='long-password-123',
                    db_target='mysql|localhost', charset='utf8mb4')
        for changes in ({'customer': 'clienttwo'}, {'db_target': ['mysql|localhost']},
                        {'db_target': 'mysql|old.example.test'},
                        {'db_target': "mysql|bad'host"}, {'db_target': 'sqlite|other.example.test'},
                        {'charset': 'invalid'}, {'db_target': 'pgsql|pg.example.test',
                                                 'charset': 'utf8mb4'}):
            with self.subTest(changes=changes), self.assertRaises(reseller.Refused):
                self.request('resellerone', 'resource-change', **(base | changes))
        self.assertEqual(secret_paths, [])
        self.request('resellerone', 'resource-change', **base)
        self.request('resellerone', 'resource-change',
                     **(base | {'db_target': 'pgsql|pg.example.test', 'charset': 'utf8'}))
        self.assertEqual([(row[5], row[6], row[7]) for row in self.commands
                          if row[0] == 'v-add-database'],
                         [('mysql', 'localhost', 'utf8mb4'),
                          ('pgsql', 'pg.example.test', 'utf8')])
        self.assertTrue(all(not Path(path).exists() for path in secret_paths))

    def test_admin_transfer_checks_target_policy_and_removal_retains_native_user(self):
        with self.assertRaises(reseller.Refused):
            self.request('admin', 'remove-reseller', reseller='resellerone', confirm='resellerone')
        with self.assertRaises(reseller.Refused):
            self.request('admin', 'transfer-customer', reseller='resellerone',
                         destination='resellertwo', customer='clientone')
        self.request('admin', 'update-reseller', reseller='resellertwo',
                     allowed_packages=['basic', 'premium'], max_users=2)
        self.request('admin', 'transfer-customer', reseller='resellerone',
                     destination='resellertwo', customer='clientone')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-list', customer='clientone', kind='web')
        self.assertIn('resellerone', self.accounts)
        result = self.request('admin', 'remove-reseller', reseller='resellerone', confirm='resellerone')
        self.assertTrue(result['native_account_retained'])
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'inventory')

    def test_webmail_requires_owned_domain_and_server_client(self):
        state = {'webmail': ''}
        config = {'WEB_SYSTEM': 'apache2', 'IMAP_SYSTEM': 'dovecot',
                  'WEBMAIL_ALIAS': 'webmail', 'WEBMAIL_SYSTEM': 'roundcube'}
        def runner(*args):
            self.commands.append(args)
            if args[0] == 'v-list-mail-domains':
                return json.dumps({'site.example': {}})
            if args[0] == 'v-list-mail-domain':
                return json.dumps({'site.example': {'WEBMAIL': state['webmail']}})
            if args[0] == 'v-list-sys-config':
                return json.dumps({'config': config})
            return ''
        self.service.runner = runner
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clienttwo',
                         kind='mail', domain='site.example', operation='webmail-enable',
                         webmail='roundcube')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone',
                         kind='mail', domain='site.example', operation='webmail-enable',
                         webmail='unapproved')
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone',
                         kind='mail', domain='site.example', operation='rate-limit',
                         rate_limit='100')
        self.request('resellerone', 'resource-change', customer='clientone',
                     kind='mail', domain='site.example', operation='webmail-enable',
                     webmail='roundcube')
        self.assertFalse(any(command[0] == 'v-change-mail-domain-rate-limit' for command in self.commands))
        self.assertIn(('v-add-mail-domain-webmail', 'clientone', 'site.example', 'roundcube'), self.commands)
        state['webmail'] = 'roundcube'
        with self.assertRaises(reseller.Refused):
            self.request('resellerone', 'resource-change', customer='clientone',
                         kind='mail', domain='site.example', operation='webmail-disable', confirm='wrong')
        self.request('resellerone', 'resource-change', customer='clientone',
                     kind='mail', domain='site.example', operation='webmail-disable',
                     confirm='site.example')
        self.assertIn(('v-delete-mail-domain-webmail', 'clientone', 'site.example'), self.commands)


if __name__ == '__main__':
    unittest.main()
