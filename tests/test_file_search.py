"""Customer file search stays inside the pinned home and bounds its work."""

import os
from pathlib import Path
import tempfile
import unittest


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_PATH'), 'Linux file descriptors required')
class FileSearchTests(unittest.TestCase):
    def test_recursive_results_pages_and_symlink_boundary(self):
        from src import fs_worker

        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as outside:
            root = Path(home)
            (root / 'scan/nested').mkdir(parents=True)
            for index in range(105):
                (root / 'scan/nested' / f'Needle-{index:03d}.txt').write_text(str(index))
            (Path(outside) / 'Needle-secret.txt').write_text('private')
            (root / 'scan/Needle-link').symlink_to(outside, target_is_directory=True)
            home_fd = os.open(home, os.O_PATH | os.O_DIRECTORY)
            try:
                request = dict(home_fd=home_fd, action='fs-search', path='scan',
                               query='needle', page=0)
                first = fs_worker.operate(request)
                second = fs_worker.operate(dict(request, page=1))
                self.assertEqual(first['total'], 105)
                self.assertEqual(first['page_size'], 100)
                self.assertEqual(len(first['entries']), 100)
                self.assertEqual(len(second['entries']), 5)
                self.assertTrue(all(item['path'].startswith('scan/nested/Needle-')
                                    for item in first['entries'] + second['entries']))
                self.assertEqual(fs_worker.operate(dict(request, page=999999))['page'], 1)
                for bad_query in ('', ' ', '\n', 'x' * 129):
                    with self.subTest(query=bad_query), self.assertRaises(fs_worker.Refused):
                        fs_worker.operate(dict(request, query=bad_query))
                with self.assertRaises(fs_worker.Refused):
                    fs_worker.operate(dict(request, page=True))
                original_limit = fs_worker.MAX_SEARCH_NODES
                try:
                    fs_worker.MAX_SEARCH_NODES = 10
                    with self.assertRaisesRegex(fs_worker.Refused, 'smaller folder'):
                        fs_worker.operate(request)
                finally:
                    fs_worker.MAX_SEARCH_NODES = original_limit
                original_matches = fs_worker.MAX_SEARCH_MATCHES
                try:
                    fs_worker.MAX_SEARCH_MATCHES = 10
                    with self.assertRaisesRegex(fs_worker.Refused, 'Refine the query'):
                        fs_worker.operate(request)
                finally:
                    fs_worker.MAX_SEARCH_MATCHES = original_matches
            finally:
                os.close(home_fd)


if __name__ == '__main__':
    unittest.main()
