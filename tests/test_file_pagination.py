"""Large customer folders remain browsable without oversized panel responses."""

import os
from pathlib import Path
import tempfile
import unittest


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_PATH'), 'Linux file descriptors required')
class FilePaginationTests(unittest.TestCase):
    def test_large_folder_pages_and_stale_page(self):
        from src import fs_worker

        with tempfile.TemporaryDirectory() as home:
            root = Path(home)
            for index in range(1001):
                (root / f'item-{index:04d}').touch()
            home_fd = os.open(home, os.O_PATH | os.O_DIRECTORY)
            try:
                seen = []
                for page in range(6):
                    result = fs_worker.operate(dict(home_fd=home_fd, action='fs-list',
                                                    path='', page=page))
                    self.assertEqual(result['total'], 1001)
                    self.assertEqual(result['page_size'], 200)
                    self.assertEqual(result['page'], page)
                    seen.extend(item['name'] for item in result['entries'])
                self.assertEqual(seen, sorted(path.name for path in root.iterdir()))
                stale = fs_worker.operate(dict(home_fd=home_fd, action='fs-list',
                                               path='', page=999999))
                self.assertEqual(stale['page'], 5)
                self.assertEqual(len(stale['entries']), 1)
                for bad in (-1, True, '1', 1000001):
                    with self.subTest(page=bad), self.assertRaises(fs_worker.Refused):
                        fs_worker.operate(dict(home_fd=home_fd, action='fs-list',
                                               path='', page=bad))
            finally:
                os.close(home_fd)


if __name__ == '__main__':
    unittest.main()
