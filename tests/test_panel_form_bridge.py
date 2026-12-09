"""Keep static reseller form inputs connected to the PHP request bridge."""

from pathlib import Path
import re
import unittest


PANEL = Path(__file__).resolve().parents[1] / 'panel'


class PanelFormBridgeTests(unittest.TestCase):
    def test_static_form_names_are_forwarded_or_handled_separately(self):
        index = (PANEL / 'index.php').read_text(encoding='utf-8')
        start = index.index("$request = ['actor' => $actor, 'action' => $action]")
        bridge = re.search(r"foreach \(\[(.*?)\] as \$field\)", index[start:], re.S)
        self.assertIsNotNone(bridge)
        forwarded = set(re.findall(r"'([^']+)'", bridge.group(1)))
        form_names = set()
        for path in PANEL.glob('*.php'):
            form_names.update(re.findall(
                r'name="([A-Za-z_][A-Za-z0-9_]*(?:\[\])?)"',
                path.read_text(encoding='utf-8')))
        # These are processed outside the generic scalar POST bridge.
        separate = {'token', 'action', 'allowed_packages[]', 'le_aliases[]',
                    'api_permissions[]', 'credential_email', 'max_users',
                    'download', 'q', 'selected[]', 'selected_customers[]',
                    'selected_resources[]',
                    'bulk_operation', 'confirm_bulk_delete', 'sort', 'view', 'add', 'viewport'}
        self.assertEqual(form_names - forwarded - separate, set())


if __name__ == '__main__':
    unittest.main()
