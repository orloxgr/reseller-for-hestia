"""The native site archive is streamed only for an owned WEB domain."""

import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock


if os.name != 'posix':
    sys.modules.setdefault('pwd', types.SimpleNamespace(getpwnam=lambda username: None))
MODULE = Path(__file__).resolve().parents[1] / 'src/reseller.py'
spec = importlib.util.spec_from_file_location('reseller_site_test', MODULE)
reseller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reseller)


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                     'Root-owned native archive fixture requires a root Linux test runner.')
class SiteDownloadTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.filename = 'client_site.example_2026-12-09_13-00-00.zip'
        self.path = self.folder / self.filename
        self.path.write_bytes(b'PK\x03\x04native site archive')
        self.service = reseller.Service()
        self.request = dict(actor='seller', action='site-download', customer='client',
                            domain='site.example')

    def stream(self, native_output=None, customer=None):
        output = io.BytesIO()
        native_output = native_output or f'{self.filename}\n{self.path}\n'
        with (mock.patch.object(self.service, 'actor', return_value=('reseller', {})),
              mock.patch.object(self.service, 'customer', side_effect=customer or (lambda *args: {})),
              mock.patch.object(self.service, '_web_domain', return_value={}),
              mock.patch.object(self.service, '_backup_folder', return_value=str(self.folder)),
              mock.patch.object(self.service, 'runner', return_value=native_output),
              mock.patch.object(reseller.sys, 'stdout', types.SimpleNamespace(buffer=output))):
            self.service.site_download(self.request)
        header, body = output.getvalue().split(b'\n', 1)
        return json.loads(header), body

    def test_native_zip_and_customer_access_rechecked_after_generation(self):
        expected = self.path.read_bytes()
        header, body = self.stream()
        self.assertEqual(body, expected)
        self.assertEqual(header['filename'], self.filename)
        self.assertFalse(self.path.exists())
        calls = 0
        def customer(*args):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise reseller.Refused('access changed')
            return {}
        with self.assertRaisesRegex(reseller.Refused, 'access changed'):
            self.stream(customer=customer)

    def test_foreign_archive_path_and_symlink_refused(self):
        with self.assertRaisesRegex(reseller.Refused, 'location is invalid'):
            self.stream(native_output=f'{self.filename}\n/etc/passwd\n')
        self.path.unlink()
        self.path.symlink_to(self.folder / 'other.zip')
        with self.assertRaises(OSError):
            self.stream()

    def test_range_is_refused_before_creating_a_new_native_archive(self):
        runner = mock.Mock()
        with (mock.patch.object(self.service, 'actor', return_value=('reseller', {})),
              mock.patch.object(self.service, 'customer', return_value={}),
              mock.patch.object(self.service, '_web_domain', return_value={}),
              mock.patch.object(self.service, 'runner', runner)):
            with self.assertRaisesRegex(reseller.Refused, 'byte ranges'):
                self.service.site_download({**self.request, 'range': 'bytes=0-9'})
        runner.assert_not_called()


if __name__ == '__main__':
    unittest.main()
