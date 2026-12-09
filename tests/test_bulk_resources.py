"""Exercise the PHP bulk-resource preflight and native-action bridge contract."""

from pathlib import Path
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]
PHP = '/usr/local/hestia/php/bin/php' if Path('/usr/local/hestia/php/bin/php').is_file() else shutil.which('php')


@unittest.skipUnless(PHP, 'PHP CLI is required for bulk-resource checks')
class BulkResourceCases(unittest.TestCase):
    def test_preflight_and_routes(self):
        result = subprocess.run([PHP, str(ROOT / 'tests' / 'test_bulk_resources_cases.php')],
                                cwd=ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Bulk resource cases passed.', result.stdout)


if __name__ == '__main__':
    unittest.main()
