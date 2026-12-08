"""Credential emails are opt-in and contain only escaped, authorized details."""

import json
from pathlib import Path
import shutil
import subprocess
import unittest


PANEL = Path(__file__).resolve().parents[1] / 'panel' / 'credential_email.php'
PHP = '/usr/local/hestia/php/bin/php' if Path('/usr/local/hestia/php/bin/php').is_file() else shutil.which('php')


@unittest.skipUnless(PHP, 'PHP is unavailable')
class CredentialEmailTests(unittest.TestCase):
    def prepare(self, request, recipient):
        code = ('require ' + json.dumps(str(PANEL)) + '; '
                '$input = json_decode(stream_get_contents(STDIN), true); '
                'try { echo json_encode(reseller_credential_email($input[0], $input[1]), JSON_THROW_ON_ERROR); } '
                'catch (InvalidArgumentException $e) { echo json_encode(["error" => $e->getMessage()]); }')
        result = subprocess.run([PHP, '-r', code], input=json.dumps([request, recipient]),
                                text=True, capture_output=True, check=True)
        return json.loads(result.stdout)

    def matches(self, request, result):
        code = ('require ' + json.dumps(str(PANEL)) + '; '
                '$input = json_decode(stream_get_contents(STDIN), true); '
                'echo json_encode(reseller_credential_email_matches($input[0], $input[1]));')
        process = subprocess.run([PHP, '-r', code], input=json.dumps([request, result]),
                                 text=True, capture_output=True, check=True)
        return json.loads(process.stdout)

    def test_mail_address_and_password_are_escaped(self):
        request = dict(action='resource-change', kind='mail-accounts', operation='add',
                       customer='sample', domain='example.test', account='info',
                       password='<secret>&"')
        self.assertIsNone(self.prepare(request, ''))
        result = self.prepare(request, 'recipient@example.test')
        self.assertEqual(result['to'], 'recipient@example.test')
        self.assertIn('info@example.test', result['body'])
        self.assertIn('&lt;secret&gt;&amp;&quot;', result['body'])
        self.assertNotIn('<secret>', result['body'])

    def test_only_credential_operations_may_request_email(self):
        request = dict(action='resource-change', kind='web', operation='delete',
                       customer='sample', domain='example.test', password='secret')
        self.assertIn('error', self.prepare(request, 'recipient@example.test'))
        request['operation'] = 'ftp-add'
        request['ftp_suffix'] = 'site'
        self.assertIn('sample_site', self.prepare(request, 'recipient@example.test')['body'])
        self.assertIn('error', self.prepare(request, 'bad\r\naddress@example.test'))
        request.update(kind='db', operation='add', database='app', dbuser='writer')
        self.assertIn('sample_writer', self.prepare(request, 'recipient@example.test')['body'])

    def test_new_panel_account_email_requires_matching_creation(self):
        for action, field in [('create-customer', 'customer'), ('create-reseller', 'reseller')]:
            with self.subTest(action=action):
                request = dict(action=action, password='<new-secret>&', **{field: 'newuser'})
                prepared = self.prepare(request, 'recipient@example.test')
                self.assertEqual(prepared['to'], 'recipient@example.test')
                self.assertIn('Username: newuser', prepared['body'])
                self.assertIn('&lt;new-secret&gt;&amp;', prepared['body'])
                self.assertTrue(self.matches(request, {field: 'newuser'}))
                self.assertFalse(self.matches(request, {field: 'someoneelse'}))
                self.assertFalse(self.matches(request, {}))


if __name__ == '__main__':
    unittest.main()
