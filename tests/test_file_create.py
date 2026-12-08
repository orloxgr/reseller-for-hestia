"""Creating a customer text file must never replace existing content."""

import os
from pathlib import Path
import tempfile
import unittest


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_PATH'), 'Linux file descriptors required')
class FileCreateTests(unittest.TestCase):
    def test_create_refuses_existing_file_and_symlink(self):
        from src import fs_worker

        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as outside:
            root = Path(home)
            foreign = Path(outside, 'protected.txt')
            foreign.write_text('protected')
            (root / 'link.txt').symlink_to(foreign)
            home_fd = os.open(home, os.O_PATH | os.O_DIRECTORY)
            try:
                fs_worker.operate(dict(home_fd=home_fd, action='fs-create',
                                       path='new.txt', content='new content\n'))
                self.assertEqual((root / 'new.txt').read_text(), 'new content\n')
                self.assertEqual((root / 'new.txt').stat().st_mode & 0o777, 0o644)
                for path in ('new.txt', 'link.txt'):
                    with self.subTest(path=path), self.assertRaisesRegex(
                            fs_worker.Refused, 'already exists'):
                        fs_worker.operate(dict(home_fd=home_fd, action='fs-create',
                                               path=path, content='replacement'))
                self.assertEqual((root / 'new.txt').read_text(), 'new content\n')
                self.assertEqual(foreign.read_text(), 'protected')
                self.assertFalse(any(path.name.startswith('.reseller-tmp-') for path in root.iterdir()))
                with self.assertRaises(fs_worker.Refused):
                    fs_worker.operate(dict(home_fd=home_fd, action='fs-create',
                                           path='large.txt', content='x' * (32 * 1024 + 1)))
                self.assertFalse((root / 'large.txt').exists())
            finally:
                os.close(home_fd)


if __name__ == '__main__':
    unittest.main()
