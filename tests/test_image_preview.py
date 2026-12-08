"""Image previews must be small, recognizable images before inline serving."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(os.name == 'posix' and hasattr(os, 'O_PATH'), 'Linux file descriptors required')
class ImagePreviewTests(unittest.TestCase):
    def test_worker_accepts_known_image_and_refuses_spoofed_or_large_file(self):
        worker = Path(__file__).resolve().parents[1] / 'src/fs_worker.py'
        with tempfile.TemporaryDirectory() as home:
            root = Path(home)
            image = b'\x89PNG\r\n\x1a\n' + b'preview bytes'
            (root / 'image.png').write_bytes(image)
            (root / 'spoofed.png').write_bytes(b'<html>not an image</html>')
            with (root / 'large.png').open('wb') as stream:
                stream.write(image)
                stream.truncate(16 * 1024 * 1024 + 1)
            home_fd = os.open(home, os.O_PATH | os.O_DIRECTORY)
            try:
                for name, accepted in (('image.png', True), ('spoofed.png', False),
                                       ('large.png', False)):
                    with self.subTest(name=name):
                        request = dict(home_fd=home_fd, action='fs-download', path=name,
                                       preview=True)
                        result = subprocess.run([sys.executable, str(worker), '--download'],
                                                input=json.dumps(request).encode(),
                                                capture_output=True, pass_fds=(home_fd,))
                        head, _, body = result.stdout.partition(b'\n')
                        metadata = json.loads(head)
                        self.assertEqual(metadata['ok'], accepted)
                        if accepted:
                            self.assertEqual(metadata['mime'], 'image/png')
                            self.assertEqual(body, image)
                        else:
                            self.assertNotEqual(result.returncode, 0)
                bad = dict(home_fd=home_fd, action='fs-download', path='image.png',
                           preview='yes')
                result = subprocess.run([sys.executable, str(worker), '--download'],
                                        input=json.dumps(bad).encode(),
                                        capture_output=True, pass_fds=(home_fd,))
                self.assertFalse(json.loads(result.stdout)['ok'])
            finally:
                os.close(home_fd)


if __name__ == '__main__':
    unittest.main()
