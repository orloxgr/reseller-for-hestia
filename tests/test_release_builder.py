"""The public source archive must not pick up local untracked code."""

import gzip
import importlib.util
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch


MODULE = Path(__file__).resolve().parents[1] / 'tools/build_release.py'
spec = importlib.util.spec_from_file_location('build_release', MODULE)
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class ReleaseBuilderTests(unittest.TestCase):
    def test_stored_gzip_round_trip_at_block_boundaries(self):
        for size in (0, 1, 65535, 65536, 131071):
            with self.subTest(size=size):
                payload = b'content' * (size // 7) + b'x' * (size % 7)
                compressed = builder.stored_gzip(payload)
                self.assertEqual(gzip.decompress(compressed), payload)
                self.assertEqual(compressed[:10],
                                 b'\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff')

    def test_untracked_source_file_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in builder.TOP_LEVEL:
                (root / name).write_text('fixture\n')
            (root / 'addon.json').write_text('{"version":"0.1.0"}\n')
            for name, file in (('src', 'core.py'), ('panel', 'index.php'),
                               ('tools', 'bootstrap.sh'), ('tests', 'test_dummy.py')):
                directory = root / name
                directory.mkdir()
                (directory / file).write_text('fixture\n')
            (root / 'tests/test_dummy.php').write_text('<?php echo "fixture";\n')
            subprocess.run(['git', 'init', '-q'], cwd=root, check=True)
            subprocess.run(['git', 'config', 'core.autocrlf', 'true'], cwd=root, check=True)
            subprocess.run(['git', 'add', '--', '.'], cwd=root, check=True)
            with patch.object(builder, 'ROOT', root), patch.object(builder, 'OUTPUT', root / 'dist'):
                tracked = builder.tracked_files()
                self.assertEqual(len(list(builder.files(tracked))), 8)
                asset = root / 'panel/assets/theme.css'
                asset.parent.mkdir()
                asset.write_text('fixture\n')
                subprocess.run(['git', 'add', '--', 'panel/assets/theme.css'], cwd=root, check=True)
                panel = root / 'panel/index.php'
                panel.write_bytes(b'fixture\r\n')
                builder.main()
                archive = root / 'dist/reseller-for-hestia-0.1.0.tar.gz'
                original = archive.read_bytes()
                with tarfile.open(archive, 'r:gz') as package:
                    self.assertIn('reseller-for-hestia-0.1.0/panel/assets/theme.css',
                                  package.getnames())
                    self.assertIn('reseller-for-hestia-0.1.0/tests/test_dummy.php',
                                  package.getnames())
                    self.assertEqual(package.extractfile(
                        'reseller-for-hestia-0.1.0/panel/index.php').read(), b'fixture\n')
                panel.write_bytes(b'fixture\n')
                builder.main()
                self.assertEqual(archive.read_bytes(), original)
                panel.write_text('unstaged change\n')
                with self.assertRaisesRegex(RuntimeError, 'Unstaged release changes'):
                    builder.main()
                panel.write_bytes(b'fixture\n')
                for name in ('private.py', 'private.txt'):
                    private = root / 'src' / name
                    private.write_text('private data\n')
                    with self.assertRaisesRegex(RuntimeError, 'Untracked release file'):
                        builder.main()
                    private.unlink()
                asset.unlink()
                with self.assertRaisesRegex(RuntimeError, 'Missing tracked release file'):
                    builder.main()
                self.assertEqual(archive.read_bytes(), original)


if __name__ == '__main__':
    unittest.main()
