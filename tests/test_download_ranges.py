"""Single byte ranges must never escape a download's opened file size."""

import importlib.util
import os
from pathlib import Path
import sys
import types
import unittest


sys.modules.setdefault('pwd', types.SimpleNamespace(getpwnam=lambda username: None))
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('reseller_range_test', ROOT / 'src/reseller.py')
reseller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reseller)
if os.name == 'posix':
    from src import fs_worker
else:
    fs_worker = None


class DownloadRangeTests(unittest.TestCase):
    def test_full_explicit_open_and_suffix_ranges(self):
        cases = ((None, 100, (0, 100)),
                 ('bytes=10-19', 100, (10, 10)),
                 ('bytes=95-', 100, (95, 5)),
                 ('bytes=95-999', 100, (95, 5)),
                 ('bytes=-7', 100, (93, 7)),
                 ('bytes=-999', 100, (0, 100)),
                 (None, 0, (0, 0)))
        for value, size, expected in cases:
            with self.subTest(value=value, size=size):
                self.assertEqual(reseller.download_range(value, size), expected)
                if fs_worker is not None:
                    self.assertEqual(fs_worker.download_range(value, size), expected)

    def test_invalid_ranges_are_rejected_in_both_download_backends(self):
        values = ('bytes=1-', 'bytes=-1', 'bytes=2-1', 'bytes=1-2,4-5',
                  'bytes=abc-def', 'items=0-1', 'bytes=-0', 'bytes=-',
                  'bytes=' + '9' * 81 + '-', 5)
        for value in values:
            parsers = [(reseller.download_range, reseller.Refused)]
            if fs_worker is not None:
                parsers.append((fs_worker.download_range, fs_worker.Refused))
            for parser, error in parsers:
                with self.subTest(value=value, parser=parser), self.assertRaises(error):
                    parser(value, 0 if value == 'bytes=-1' else 1)


if __name__ == '__main__':
    unittest.main()
