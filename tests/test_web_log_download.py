"""The log stream stays inside the owned Hestia web domain and log tree."""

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
spec = importlib.util.spec_from_file_location('reseller', MODULE)
reseller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reseller)


@unittest.skipUnless(os.name == 'posix' and os.geteuid() == 0,
                     'Root-owned log fixtures require a root Linux test runner.')
class WebLogDownloadTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        hestia = root / 'hestia'
        (hestia / 'conf').mkdir(parents=True)
        (hestia / 'conf/hestia.conf').write_text("WEB_SYSTEM='nginx'\n", encoding='utf-8')
        self.log_dir = root / 'logs/nginx/domains'
        self.log_dir.mkdir(parents=True)
        self.log_dir.joinpath('site.example.log').write_bytes(b'first\nsecond\n')
        self.log_dir.joinpath('site.example.error.log').write_bytes(b'error line\n')
        self.service = reseller.Service(hestia=hestia, state=root / 'state')
        self.service.log_root = root / 'logs'

    def download(self, **fields):
        request = dict(actor='seller', action='web-log-download', customer='client',
                       domain='site.example', log_type='access', **fields)
        output = io.BytesIO()
        with (mock.patch.object(self.service, 'actor', return_value=('reseller', {})),
              mock.patch.object(self.service, 'customer', return_value={}),
              mock.patch.object(self.service, '_web_domain', return_value={}),
              mock.patch.object(reseller.sys, 'stdout', types.SimpleNamespace(buffer=output))):
            self.service.web_log_download(request)
        header, body = output.getvalue().split(b'\n', 1)
        return json.loads(header), body

    def test_complete_log_and_byte_range(self):
        header, body = self.download()
        self.assertEqual(body, b'first\nsecond\n')
        self.assertEqual((header['size'], header['total_size'], header['filename']),
                         (len(body), len(body), 'site.example.access.log'))
        header, body = self.download(range='bytes=6-11')
        self.assertEqual((header['offset'], header['size'], body), (6, 6, b'second'))

    def test_foreign_customer_and_domain_refused(self):
        request = dict(actor='seller', action='web-log-download', customer='client',
                       domain='site.example', log_type='access')
        with mock.patch.object(self.service, 'actor', return_value=('reseller', {})):
            with mock.patch.object(self.service, 'customer', side_effect=reseller.Refused('foreign')):
                with self.assertRaises(reseller.Refused):
                    self.service.web_log_download(request)
            with (mock.patch.object(self.service, 'customer', return_value={}),
                  mock.patch.object(self.service, '_web_domain', side_effect=reseller.Refused('foreign'))):
                with self.assertRaises(reseller.Refused):
                    self.service.web_log_download(request)

    def test_symlink_hardlink_and_unsafe_directory_refused(self):
        log_file = self.log_dir / 'site.example.log'
        log_file.unlink()
        log_file.symlink_to(self.log_dir / 'site.example.error.log')
        with self.assertRaises(OSError):
            self.download()
        log_file.unlink()
        os.link(self.log_dir / 'site.example.error.log', log_file)
        with self.assertRaisesRegex(reseller.Refused, 'administrator review'):
            self.download()
        log_file.unlink()
        log_file.write_bytes(b'valid\n')
        self.log_dir.chmod(0o777)
        with self.assertRaisesRegex(reseller.Refused, 'administrator review'):
            self.download()


if __name__ == '__main__':
    unittest.main()
