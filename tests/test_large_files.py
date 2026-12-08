"""Large file worker operations must stream beyond the old 64 MiB limit."""

import os
import tempfile
import unittest


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_PATH'), 'Linux file descriptors required')
class LargeFileTests(unittest.TestCase):
    def test_upload_and_copy_above_64_mib(self):
        from src import fs_worker

        with tempfile.TemporaryDirectory() as home:
            source = os.path.join(home, 'source.bin')
            size = 65 * 1024 * 1024 + 3
            with open(source, 'wb') as stream:
                stream.truncate(size)
                stream.seek(size - 3)
                stream.write(b'end')
            home_fd = os.open(home, os.O_PATH | os.O_DIRECTORY)
            upload_fd = os.open(source, os.O_RDONLY)
            try:
                fs_worker.operate(dict(home_fd=home_fd, action='fs-upload',
                                       path='uploaded.bin', upload_fd=upload_fd))
                fs_worker.operate(dict(home_fd=home_fd, action='fs-copy',
                                       path='uploaded.bin', destination='copied.bin'))
                for name in ('uploaded.bin', 'copied.bin'):
                    path = os.path.join(home, name)
                    self.assertEqual(os.stat(path).st_size, size)
                    with open(path, 'rb') as stream:
                        stream.seek(size - 3)
                        self.assertEqual(stream.read(), b'end')
            finally:
                os.close(upload_fd)
                os.close(home_fd)


if __name__ == '__main__':
    unittest.main()
