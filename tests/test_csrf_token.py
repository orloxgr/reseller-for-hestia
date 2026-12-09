"""The panel requires an actual, nonempty Hestia session token."""

from pathlib import Path
import shutil
import subprocess
import unittest


PHP = shutil.which('php')
CSRF = Path(__file__).resolve().parents[1] / 'panel' / 'csrf.php'


@unittest.skipUnless(PHP, 'PHP CLI is required for the panel token check')
class CsrfTokenTests(unittest.TestCase):
    def test_empty_or_malformed_session_token_never_matches(self):
        script = r'''
            require $argv[1];
            $cases = [
                [null, '', false], ['', '', false], [[], '', false],
                ['abc', null, false], ['abc', '', false],
                ['abc', [], false], ['abc', 'xyz', false],
                ['abc', 'abc', true],
            ];
            foreach ($cases as [$expected, $supplied, $allowed]) {
                if (reseller_for_hestia_valid_csrf_token($expected, $supplied) !== $allowed) {
                    exit(1);
                }
            }
        '''
        result = subprocess.run([PHP, '-r', script, str(CSRF)],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)


if __name__ == '__main__':
    unittest.main()
