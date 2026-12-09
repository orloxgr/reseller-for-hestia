"""The uninstall boundary must never delete native customer accounts."""

import importlib.util
import json
import os
from pathlib import Path
import py_compile
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch


if os.name != 'posix':
    sys.modules.setdefault('pwd', types.SimpleNamespace(getpwnam=lambda username: None))
MODULE = Path(__file__).resolve().parents[1] / 'tools/manage.py'
spec = importlib.util.spec_from_file_location('manage', MODULE)
manage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(manage)


class UninstallTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        paths = {
            'HESTIA': root / 'hestia',
            'ACTIVE': root / 'opt/reseller-for-hestia',
            'RELEASES': root / 'opt/reseller-for-hestia.releases',
            'ROUTE': root / 'hestia/web/plugins/reseller',
            'MENU': root / 'hestia/web/js/custom_scripts/reseller-for-hestia.js',
            'COMMAND': root / 'hestia/bin/v-reseller-hestia',
            'SUDOERS': root / 'etc/sudoers.d/reseller-for-hestia',
            'STATE': root / 'var/lib/reseller-for-hestia',
            'FILEGATOR_TMP': root / 'var/cache/reseller-for-hestia-fm',
        }
        for name, value in paths.items():
            patcher = patch.object(manage, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for name in ('RELEASES', 'ROUTE', 'STATE', 'FILEGATOR_TMP'):
            directory = paths[name]
            directory.mkdir(parents=True)
            (directory / '.addon-owner').write_text(manage.ID + '\n')
        paths['FILEGATOR_TMP'].chmod(0o711)
        manage.ensure_file_manager_request_lock()
        self.hestiaweb_gid = (manage.pwd.getpwnam('hestiaweb').pw_gid
                              if os.name == 'posix' else 0)
        (paths['ROUTE'] / 'index.php').write_text('<?php\n// Managed by ' + manage.ID + '\n')
        for name, first in (('MENU', '// Managed by '), ('COMMAND', '#!/bin/sh\n# Managed by '),
                            ('SUDOERS', '# Managed by ')):
            paths[name].parent.mkdir(parents=True, exist_ok=True)
            paths[name].write_text(first + manage.ID + '\n')
        database = sqlite3.connect(paths['STATE'] / 'state.sqlite3')
        database.executescript('''
            CREATE TABLE resellers (username TEXT);
            CREATE TABLE customers (username TEXT);
            INSERT INTO resellers VALUES ('seller');
            INSERT INTO customers VALUES ('client');
        ''')
        database.close()
        self.native = root / 'hestia/data/users/client'
        self.native.mkdir(parents=True)
        (self.native / 'user.conf').write_text("ROLE='user'\n")
        self.paths = paths

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'PHP-FPM helper ownership requires root on Linux')
    def test_opcache_helper_is_readable_only_by_hestiaweb(self):
        captured = {}
        original_mkstemp = tempfile.mkstemp

        def capture_mkstemp(*args, **kwargs):
            fd, filename = original_mkstemp(*args, **kwargs)
            captured['filename'] = filename
            return fd, filename

        class ProbeSocket:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def settimeout(self, _seconds):
                pass

            def connect(self, _endpoint):
                info = os.stat(captured['filename'])
                captured['mode'] = info.st_mode & 0o777
                captured['uid'] = info.st_uid
                captured['gid'] = info.st_gid
                raise RuntimeError('permission probe complete')

        with patch.object(manage.Path, 'is_socket', return_value=True), \
             patch.object(manage.tempfile, 'mkstemp', side_effect=capture_mkstemp), \
             patch.object(manage.socket, 'socket', return_value=ProbeSocket()):
            with self.assertRaisesRegex(RuntimeError, 'permission probe complete'):
                manage.invalidate_panel_route()

        self.assertEqual(captured['mode'], 0o640)
        self.assertEqual(captured['uid'], 0)
        self.assertEqual(captured['gid'], self.hestiaweb_gid)
        self.assertFalse(Path(captured['filename']).exists())

    def test_removes_only_addon_owned_artifacts(self):
        (self.paths['STATE'] / '.user-lifecycle.lock').write_text(
            '# Managed by reseller-for-hestia\n1003.000000\n')
        if os.name == 'posix':
            (self.paths['STATE'] / '.ownership-map.lock').touch(mode=0o600)
        manage.uninstall()
        self.assertTrue((self.native / 'user.conf').exists())
        for name in ('RELEASES', 'ROUTE', 'MENU', 'COMMAND', 'SUDOERS', 'STATE',
                     'FILEGATOR_TMP'):
            self.assertFalse(self.paths[name].exists(), name)

    def test_refuses_foreign_file_without_deleting_anything(self):
        self.paths['MENU'].write_text('foreign addon\n')
        with self.assertRaises(RuntimeError):
            manage.uninstall()
        self.assertTrue(self.paths['STATE'].exists())
        self.assertTrue(self.paths['ROUTE'].exists())
        self.assertTrue((self.native / 'user.conf').exists())

    def test_refuses_unexpected_route_file(self):
        (self.paths['ROUTE'] / 'foreign.php').write_text('<?php echo 1;')
        with self.assertRaises(RuntimeError):
            manage.uninstall()
        self.assertTrue((self.paths['ROUTE'] / 'foreign.php').exists())
        self.assertTrue(self.paths['STATE'].exists())

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'FileGator storage ownership check requires root on Linux')
    def test_uninstall_removes_only_isolated_filegator_storage(self):
        account = manage.pwd.getpwnam('hestiaweb')
        leaf = self.paths['FILEGATOR_TMP'] / ('a' * 64)
        leaf.mkdir(mode=0o700)
        os.chown(leaf, account.pw_uid, account.pw_gid)
        item = leaf / 'upload-part'
        item.write_bytes(b'temporary data')
        os.chown(item, account.pw_uid, account.pw_gid)
        manage.uninstall()
        self.assertFalse(self.paths['FILEGATOR_TMP'].exists())
        self.assertTrue((self.native / 'user.conf').exists())

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'FileGator request locks require root on Linux')
    def test_uninstall_refuses_active_file_manager_request(self):
        gate = self.paths['FILEGATOR_TMP'] / manage.FILEGATOR_REQUEST_LOCK
        with gate.open('rb') as handle:
            manage.fcntl.flock(handle, manage.fcntl.LOCK_SH)
            with self.assertRaisesRegex(RuntimeError, 'File Manager request is still running'):
                manage.uninstall()
        self.assertTrue(self.paths['ROUTE'].exists())
        self.assertTrue(gate.exists())
        self.assertTrue((self.native / 'user.conf').exists())

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'FileGator storage ownership check requires root on Linux')
    def test_uninstall_refuses_filegator_storage_symlink(self):
        account = manage.pwd.getpwnam('hestiaweb')
        leaf = self.paths['FILEGATOR_TMP'] / ('b' * 64)
        leaf.mkdir(mode=0o700)
        os.chown(leaf, account.pw_uid, account.pw_gid)
        (leaf / 'unmanaged').symlink_to(self.native / 'user.conf')
        with self.assertRaisesRegex(RuntimeError, 'unexpected file manager storage'):
            manage.uninstall()
        self.assertTrue((self.native / 'user.conf').exists())
        self.assertTrue(self.paths['FILEGATOR_TMP'].exists())

    def test_refuses_unexpected_state_file(self):
        foreign = self.paths['STATE'] / 'foreign-data'
        foreign.write_text('leave this file alone\n')
        with self.assertRaisesRegex(RuntimeError, 'unexpected addon state'):
            manage.uninstall()
        self.assertEqual(foreign.read_text(), 'leave this file alone\n')
        self.assertTrue(self.paths['ROUTE'].exists())
        self.assertTrue((self.native / 'user.conf').exists())

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'Ownership lock metadata requires root on Linux')
    def test_refuses_changed_ownership_lock_without_removing_addon(self):
        ownership_lock = self.paths['STATE'] / '.ownership-map.lock'
        ownership_lock.write_text('foreign contents')
        ownership_lock.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, 'changed ownership lock'):
            manage.uninstall()
        self.assertTrue(ownership_lock.exists())
        self.assertTrue(self.paths['ROUTE'].exists())
        self.assertTrue((self.native / 'user.conf').exists())

    def test_open_terminal_session_blocks_uninstall(self):
        database = sqlite3.connect(self.paths['STATE'] / 'state.sqlite3')
        database.execute('CREATE TABLE terminal_sessions (id TEXT)')
        database.execute('INSERT INTO terminal_sessions VALUES (?)', ('a' * 32,))
        database.commit()
        database.close()
        with self.assertRaisesRegex(RuntimeError, 'Close Web Terminal sessions'):
            manage.uninstall()
        self.assertTrue(self.paths['STATE'].exists())
        self.assertTrue((self.native / 'user.conf').exists())

    def test_refuses_unmanaged_release_directory(self):
        foreign = self.paths['RELEASES'] / 'foreign'
        foreign.mkdir()
        (foreign / 'keep.txt').write_text('unmanaged')
        with self.assertRaisesRegex(RuntimeError, 'unmanaged addon release'):
            manage.uninstall()
        self.assertTrue((foreign / 'keep.txt').is_file())
        self.assertTrue((self.native / 'user.conf').is_file())

    def test_release_accepts_only_bytecode_compiled_from_unchanged_source(self):
        release = self.paths['RELEASES'] / 'release-current'
        source = release / 'src/reseller.py'
        source.parent.mkdir(parents=True)
        source.write_text('VALUE = 1\n')
        (release / manage.MARKER).write_text(manage.RELEASE_MARKER_TEXT)
        (release / manage.RELEASE_MANIFEST).write_text(
            json.dumps(manage.release_inventory(release)) + '\n')
        cache = Path(importlib.util.cache_from_source(str(source)))
        py_compile.compile(str(source), cfile=str(cache), doraise=True)
        manage.check_release(release)
        py_compile.compile(str(source), cfile=str(cache),
                           dfile=str(self.paths['ACTIVE'] / 'src/reseller.py'), doraise=True)
        manage.check_release(release)
        cache.write_bytes(cache.read_bytes() + b'foreign change')
        with self.assertRaisesRegex(RuntimeError, 'Refusing changed addon release'):
            manage.check_release(release)
        cache.unlink()
        (cache.parent / 'foreign.pyc').write_bytes(b'foreign data')
        with self.assertRaisesRegex(RuntimeError, 'Refusing unexpected addon release entry'):
            manage.check_release(release)

    def test_static_assets_are_owned_and_removed(self):
        for name in manage.ASSETS:
            (self.paths['ROUTE'] / name).write_text('// Managed by ' + manage.ID + '\n')
        (self.paths['ROUTE'] / manage.ASSETS[0]).write_text('foreign asset\n')
        with self.assertRaises(RuntimeError):
            manage.uninstall()
        self.assertTrue((self.native / 'user.conf').exists())
        (self.paths['ROUTE'] / manage.ASSETS[0]).write_text('// Managed by ' + manage.ID + '\n')
        manage.uninstall()
        self.assertFalse(self.paths['ROUTE'].exists())
        self.assertTrue((self.native / 'user.conf').exists())

    @unittest.skipUnless(os.name == 'posix', 'Installed release symlink required')
    def test_upgrade_and_uninstall_refuse_modified_managed_content(self):
        release = self.paths['RELEASES'] / 'release-current'
        (release / 'panel').mkdir(parents=True)
        (release / manage.MARKER).write_text(manage.ID + '\n')
        menu = '// Managed by ' + manage.ID + '\nmenu\n'
        (release / 'panel/menu.js').write_text(menu)
        self.paths['ACTIVE'].symlink_to(release, target_is_directory=True)
        self.paths['MENU'].write_text(menu)
        self.paths['COMMAND'].write_text(manage.command_text())
        self.paths['SUDOERS'].write_text(manage.sudo_text())
        (self.paths['ROUTE'] / 'index.php').write_text(manage.route_text(release))
        for name in manage.ASSETS:
            (release / 'panel' / name).write_text('asset ' + name + '\n')
            (self.paths['ROUTE'] / name).write_text(
                '// Managed by ' + manage.ID + '\nasset ' + name + '\n')
        (release / manage.MARKER).write_text(manage.RELEASE_MARKER_TEXT)
        (release / manage.RELEASE_MANIFEST).write_text(
            json.dumps(manage.release_inventory(release)) + '\n')

        manage.check_installation()
        missing_asset = self.paths['ROUTE'] / manage.ASSETS[0]
        missing_content = missing_asset.read_text()
        missing_asset.unlink()
        with self.assertRaisesRegex(RuntimeError, 'Missing addon file'):
            manage.check_installation()
        missing_asset.write_text(missing_content)

        managed = [self.paths['MENU'], self.paths['COMMAND'], self.paths['SUDOERS'],
                   self.paths['ROUTE'] / 'index.php',
                   *(self.paths['ROUTE'] / name for name in manage.ASSETS)]
        for path in managed:
            with self.subTest(path=path.name):
                original = path.read_text()
                path.write_text(original + 'foreign change\n')
                with self.assertRaisesRegex(RuntimeError, 'Refusing unmanaged file'):
                    manage.install()
                with self.assertRaisesRegex(RuntimeError, 'Refusing unmanaged file'):
                    manage.uninstall()
                self.assertEqual(path.read_text(), original + 'foreign change\n')
                self.assertTrue((self.native / 'user.conf').exists())
                path.write_text(original)
        source = release / 'panel/menu.js'
        source.write_text(menu + 'foreign change\n')
        with self.assertRaisesRegex(RuntimeError, 'Refusing changed addon release'):
            manage.uninstall()
        source.write_text(menu)
        foreign = release / 'foreign.txt'
        foreign.write_text('leave this file alone\n')
        with self.assertRaisesRegex(RuntimeError, 'Refusing changed addon release'):
            manage.install()
        self.assertEqual(foreign.read_text(), 'leave this file alone\n')
        foreign.unlink()
        manifest = release / manage.RELEASE_MANIFEST
        manifest_text = manifest.read_text()
        manifest.unlink()
        with self.assertRaisesRegex(RuntimeError, 'without manifest'):
            manage.uninstall()
        manifest.write_text(manifest_text)
        manage.check_targets()
        self.assertTrue(self.paths['STATE'].exists())

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'Linux installer and symlink boundary required')
    def test_failed_upgrade_restores_previous_static_assets(self):
        hestia = self.paths['HESTIA']
        for name in ('web/inc/main.php', 'web/templates/includes/js.php', 'bin/v-add-user'):
            path = hestia / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('fixture\n')
        old = self.paths['RELEASES'] / 'release-old'
        (old / 'panel').mkdir(parents=True)
        (old / '.addon-owner').write_text(manage.ID + '\n')
        (old / 'panel/menu.js').write_text('// Managed by ' + manage.ID + '\n')
        self.paths['ACTIVE'].symlink_to(old, target_is_directory=True)
        self.paths['COMMAND'].write_text(manage.command_text())
        self.paths['SUDOERS'].write_text(manage.sudo_text())
        (self.paths['ROUTE'] / 'index.php').write_text(manage.route_text(old))
        original_route = (self.paths['ROUTE'] / 'index.php').read_text()
        old_asset = '// Managed by ' + manage.ID + '\nold upload script\n'
        (old / 'panel/upload.js').write_text('old upload script\n')
        (self.paths['ROUTE'] / 'upload.js').write_text(old_asset)

        def fake_run(args, *unused, **kwargs):
            if args[0] == '/usr/sbin/visudo':
                raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0, stdout='', stderr='')

        with patch.object(manage.pwd, 'getpwnam',
                          return_value=types.SimpleNamespace(pw_name='hestiaweb',
                                                             pw_gid=self.hestiaweb_gid)):
            with patch.object(manage.subprocess, 'run', side_effect=fake_run):
                with patch.object(manage, 'invalidate_panel_route'):
                    with self.assertRaises(subprocess.CalledProcessError):
                        manage.install()
        self.assertEqual(self.paths['ACTIVE'].resolve(), old)
        self.assertEqual((self.paths['ROUTE'] / 'index.php').read_text(), original_route)
        self.assertEqual((self.paths['ROUTE'] / 'upload.js').read_text(), old_asset)
        for name in manage.ASSETS:
            if name != 'upload.js':
                self.assertFalse((self.paths['ROUTE'] / name).exists(), name)
        self.assertEqual([path for path in self.paths['RELEASES'].iterdir() if path.is_dir()], [old])

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'Linux installer and symlink boundary required')
    def test_upgrade_retires_old_file_manager_assets(self):
        hestia = self.paths['HESTIA']
        for name in ('web/inc/main.php', 'web/templates/includes/js.php', 'bin/v-add-user'):
            path = hestia / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('fixture\n')
        old = self.paths['RELEASES'] / 'release-old'
        (old / 'panel').mkdir(parents=True)
        (old / '.addon-owner').write_text(manage.ID + '\n')
        (old / 'panel/menu.js').write_text('// Managed by ' + manage.ID + '\n')
        for name in manage.RETIRED_ASSETS:
            (old / 'panel' / name).write_text('legacy ' + name + '\n')
            (self.paths['ROUTE'] / name).write_text(
                '// Managed by ' + manage.ID + '\nlegacy ' + name + '\n')
        self.paths['ACTIVE'].symlink_to(old, target_is_directory=True)
        self.paths['COMMAND'].write_text(manage.command_text())
        self.paths['SUDOERS'].write_text(manage.sudo_text())
        (self.paths['ROUTE'] / 'index.php').write_text(manage.route_text(old))

        def fake_run(args, *unused, **kwargs):
            return subprocess.CompletedProcess(args, 0, stdout='', stderr='')

        with patch.object(manage.pwd, 'getpwnam',
                          return_value=types.SimpleNamespace(pw_name='hestiaweb',
                                                             pw_gid=self.hestiaweb_gid)):
            with patch.object(manage.subprocess, 'run', side_effect=fake_run):
                with patch.object(manage, 'invalidate_panel_route'):
                    manage.install()
        manage.check_installation()
        self.assertFalse(old.exists())
        for name in manage.RETIRED_ASSETS:
            self.assertFalse((self.paths['ROUTE'] / name).exists(), name)
        manage.uninstall()
        self.assertTrue((self.native / 'user.conf').exists())

    def prepare_fresh_install_failure(self):
        hestia = self.paths['HESTIA']
        for name in ('web/inc/main.php', 'web/templates/includes/js.php', 'bin/v-add-user'):
            path = hestia / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('fixture\n')
        for name in ('MENU', 'COMMAND', 'SUDOERS'):
            self.paths[name].unlink()
        for name in ('ROUTE', 'RELEASES', 'STATE', 'FILEGATOR_TMP'):
            shutil.rmtree(self.paths[name])

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'Linux installer and symlink boundary required')
    def test_failed_fresh_install_removes_addon_artifacts(self):
        self.prepare_fresh_install_failure()

        def fake_run(args, *unused, **kwargs):
            if args[0] == '/usr/sbin/visudo':
                raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0, stdout='', stderr='')

        with patch.object(manage.pwd, 'getpwnam',
                          return_value=types.SimpleNamespace(pw_name='hestiaweb',
                                                             pw_gid=self.hestiaweb_gid)):
            with patch.object(manage.subprocess, 'run', side_effect=fake_run):
                with self.assertRaises(subprocess.CalledProcessError):
                    manage.install()
        for name in ('ACTIVE', 'RELEASES', 'ROUTE', 'MENU', 'COMMAND', 'SUDOERS', 'STATE',
                     'FILEGATOR_TMP'):
            self.assertFalse(self.paths[name].exists() or self.paths[name].is_symlink(), name)
        self.assertTrue((self.native / 'user.conf').exists())

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'Linux installer and symlink boundary required')
    def test_failed_fresh_install_preserves_unexpected_state(self):
        self.prepare_fresh_install_failure()
        foreign = self.paths['STATE'] / 'foreign-data'

        def fake_run(args, *unused, **kwargs):
            if args[0] == '/usr/sbin/visudo':
                foreign.write_text('leave this file alone\n')
                raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0, stdout='', stderr='')

        with patch.object(manage.pwd, 'getpwnam',
                          return_value=types.SimpleNamespace(pw_name='hestiaweb',
                                                             pw_gid=self.hestiaweb_gid)):
            with patch.object(manage.subprocess, 'run', side_effect=fake_run):
                with self.assertRaises(subprocess.CalledProcessError):
                    manage.install()
        self.assertEqual(foreign.read_text(), 'leave this file alone\n')
        self.assertTrue((self.native / 'user.conf').exists())

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'Linux installer and symlink boundary required')
    def test_failed_install_preserves_foreign_route_content(self):
        self.prepare_fresh_install_failure()
        foreign = self.paths['ROUTE'] / 'foreign.php'

        def fake_run(args, *unused, **kwargs):
            if args[0] == '/usr/sbin/visudo':
                foreign.write_text('<?php echo "foreign";\n')
                raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0, stdout='', stderr='')

        with patch.object(manage.pwd, 'getpwnam',
                          return_value=types.SimpleNamespace(pw_name='hestiaweb',
                                                             pw_gid=self.hestiaweb_gid)):
            with patch.object(manage.subprocess, 'run', side_effect=fake_run):
                with self.assertRaisesRegex(RuntimeError, 'addon files changed'):
                    manage.install()
        self.assertEqual(foreign.read_text(), '<?php echo "foreign";\n')
        self.assertTrue(self.paths['ACTIVE'].is_symlink())
        self.assertTrue((self.native / 'user.conf').exists())

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                         'Linux installer and symlink boundary required')
    def test_failed_opcache_invalidation_keeps_both_releases_available(self):
        # Model an upgrade from the prior release, which had no request gate.
        (self.paths['FILEGATOR_TMP'] / manage.FILEGATOR_REQUEST_LOCK).unlink()
        hestia = self.paths['HESTIA']
        for name in ('web/inc/main.php', 'web/templates/includes/js.php', 'bin/v-add-user'):
            path = hestia / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('fixture\n')
        old = self.paths['RELEASES'] / 'release-old'
        (old / 'panel').mkdir(parents=True)
        (old / '.addon-owner').write_text(manage.ID + '\n')
        (old / 'panel/menu.js').write_text('// Managed by ' + manage.ID + '\n')
        self.paths['ACTIVE'].symlink_to(old, target_is_directory=True)
        self.paths['COMMAND'].write_text(manage.command_text())
        self.paths['SUDOERS'].write_text(manage.sudo_text())
        (self.paths['ROUTE'] / 'index.php').write_text(manage.route_text(old))
        original_route = (self.paths['ROUTE'] / 'index.php').read_text()

        def fake_run(args, *unused, **kwargs):
            return subprocess.CompletedProcess(args, 0, stdout='', stderr='')

        with patch.object(manage.pwd, 'getpwnam',
                          return_value=types.SimpleNamespace(pw_name='hestiaweb',
                                                             pw_gid=self.hestiaweb_gid)):
            with patch.object(manage.subprocess, 'run', side_effect=fake_run):
                with patch.object(manage, 'invalidate_panel_route',
                                  side_effect=RuntimeError('FPM unavailable')):
                    with self.assertRaisesRegex(RuntimeError, 'FPM unavailable'):
                        manage.install()
        self.assertEqual(self.paths['ACTIVE'].resolve(), old)
        self.assertEqual((self.paths['ROUTE'] / 'index.php').read_text(), original_route)
        self.assertFalse((self.paths['FILEGATOR_TMP'] / manage.FILEGATOR_REQUEST_LOCK).exists())
        releases = [path for path in self.paths['RELEASES'].iterdir() if path.is_dir()]
        self.assertEqual(len(releases), 2)
        self.assertIn(old, releases)

    def test_pending_web_ip_change_blocks_uninstall_until_recovered(self):
        database = sqlite3.connect(self.paths['STATE'] / 'state.sqlite3')
        database.executescript('''
            CREATE TABLE web_ip_changes (customer TEXT PRIMARY KEY);
            INSERT INTO web_ip_changes VALUES ('client');
        ''')
        database.close()
        with self.assertRaisesRegex(RuntimeError, 'Recover pending WEB IP'):
            manage.uninstall()
        self.assertTrue(self.paths['STATE'].exists())
        self.assertTrue(self.paths['ROUTE'].exists())
        self.assertTrue((self.native / 'user.conf').exists())
        database = sqlite3.connect(self.paths['STATE'] / 'state.sqlite3')
        database.execute('DELETE FROM web_ip_changes')
        database.commit()
        database.close()
        manage.uninstall()
        self.assertFalse(self.paths['STATE'].exists())
        self.assertTrue((self.native / 'user.conf').exists())

    def test_pending_dkim_change_blocks_uninstall_until_recovered(self):
        database = sqlite3.connect(self.paths['STATE'] / 'state.sqlite3')
        database.executescript('''
            CREATE TABLE mail_dkim_changes (customer TEXT PRIMARY KEY);
            INSERT INTO mail_dkim_changes VALUES ('client');
        ''')
        database.close()
        with self.assertRaisesRegex(RuntimeError, 'Recover pending DKIM selector'):
            manage.uninstall()
        self.assertTrue(self.paths['STATE'].exists())
        self.assertTrue((self.native / 'user.conf').exists())
        database = sqlite3.connect(self.paths['STATE'] / 'state.sqlite3')
        database.execute('DELETE FROM mail_dkim_changes')
        database.commit()
        database.close()
        manage.uninstall()
        self.assertFalse(self.paths['STATE'].exists())
        self.assertTrue((self.native / 'user.conf').exists())

    @unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0, 'Root native staging required')
    def test_uninstall_removes_job_private_native_database_staging(self):
        backup = self.paths['STATE'].parent / 'backup'
        backup.mkdir(mode=0o700)
        job_id = 'c' * 32
        stage = backup / ('.reseller-for-hestia-db-' + job_id)
        stage.mkdir(mode=0o700)
        (stage / 'partial.sql').write_text('temporary native data')
        exports = self.paths['STATE'] / 'database-exports'
        exports.mkdir(mode=0o700)
        (exports / (job_id + '.sql.gz')).write_bytes(b'private export')
        database = sqlite3.connect(self.paths['STATE'] / 'state.sqlite3')
        database.executescript('''
            CREATE TABLE database_export_jobs (
                id TEXT PRIMARY KEY, reseller TEXT, customer TEXT, identity TEXT,
                database_name TEXT, db_type TEXT, status TEXT, message TEXT,
                pid INTEGER, created_at INTEGER, updated_at INTEGER, backup_folder TEXT
            );
        ''')
        now = int(time.time())
        database.execute('INSERT INTO database_export_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                         (job_id, 'seller', 'client', 'identity', 'client_site', 'mysql',
                          'done', '', None, now, now, str(backup)))
        database.commit()
        database.close()
        manage.uninstall()
        self.assertFalse(stage.exists())
        self.assertFalse(self.paths['STATE'].exists())
        self.assertTrue((self.native / 'user.conf').exists())

    @unittest.skipUnless(os.name == 'posix', 'Linux file locks required')
    def test_active_operation_blocks_uninstall(self):
        import fcntl

        path = self.paths['STATE'] / '.operation-lock'
        path.write_text('# Managed by ' + manage.ID + '\n')
        fd = os.open(path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH)
            with self.assertRaises(RuntimeError):
                manage.uninstall()
            self.assertTrue(self.paths['STATE'].exists())
            self.assertTrue(self.paths['ROUTE'].exists())
        finally:
            os.close(fd)
        manage.uninstall()
        self.assertFalse(self.paths['STATE'].exists())


class SourceSafetyTests(unittest.TestCase):
    @unittest.skipUnless(os.name == 'posix', 'Linux source symlinks required')
    def test_install_source_refuses_links_outside_addon(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / 'source'
            for name in ('src', 'panel', 'tools'):
                (source / name).mkdir(parents=True)
            for name in ('addon.json', 'LICENSE', 'README.md', 'tools/manage.py',
                         'src/reseller.py', 'panel/index.php'):
                (source / name).write_text('fixture\n')
            cache = source / 'src/__pycache__'
            cache.mkdir()
            (cache / 'reseller.pyc').write_bytes(b'local bytecode')
            outside = Path(temporary) / 'private-data'
            outside.write_text('must not be copied\n')
            with patch.object(manage, 'SOURCE', source):
                manage.check_source()
                linked = source / 'src/private.txt'
                linked.symlink_to(outside)
                with self.assertRaisesRegex(RuntimeError, 'Linked or invalid addon source'):
                    manage.check_source()
                with patch.object(manage, 'check_targets') as targets, \
                     patch.object(manage, 'mkdir_owned') as mkdir:
                    with self.assertRaisesRegex(RuntimeError, 'Linked or invalid addon source'):
                        manage.install()
                    targets.assert_not_called()
                    mkdir.assert_not_called()
                linked.unlink()
                (source / 'panel/index.php').unlink()
                (source / 'panel').rmdir()
                (source / 'panel').symlink_to(source / 'src', target_is_directory=True)
                with self.assertRaisesRegex(RuntimeError, 'Missing or linked addon source directory'):
                    manage.check_source()


if __name__ == '__main__':
    unittest.main()
