import importlib.util
import pathlib
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('dashboard', pathlib.Path(__file__).parent / 'dashboard.py')
dashboard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dashboard)

class DashboardTests(unittest.TestCase):
    def test_uplink_observation_states(self):
        now = 1000
        cases = [
            ({}, (0, 'no_handshake')),
            ({'peer': {'latest-handshakes': ['0']}}, (0, 'no_handshake')),
            ({'peer': {'latest-handshakes': ['820']}}, (820, 'recent')),
            ({'peer': {'latest-handshakes': ['819']}}, (819, 'stale')),
            ({'peer': {'latest-handshakes': ['1001']}}, (0, 'unknown')),
            ({'peer': {'latest-handshakes': ['-1']}}, (0, 'unknown')),
            ({'peer': {}}, (0, 'unknown')),
            ({'peer': {'latest-handshakes': []}}, (0, 'unknown')),
            ({'peer': {'latest-handshakes': ['invalid']}}, (0, 'unknown')),
            ({'a': {'latest-handshakes': ['819']}, 'b': {'latest-handshakes': ['900']}}, (900, 'recent')),
        ]
        for peers, expected in cases:
            with self.subTest(peers=peers), patch.object(dashboard, 'read_peers', return_value=peers) as read:
                self.assertEqual(dashboard.uplink_status(now), expected)
                read.assert_called_once_with('awg1')
        for error in (OSError('unavailable'), dashboard.subprocess.TimeoutExpired('awg', 5)):
            with self.subTest(error=type(error).__name__), patch.object(dashboard, 'read_peers', side_effect=error):
                self.assertEqual(dashboard.uplink_status(now), (0, 'unknown'))

    def test_import_and_counter_reset(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(dashboard, 'DB', pathlib.Path(temp) / 'db.sqlite'), patch.object(dashboard, 'client_names', return_value={'key1': 'Windows'}):
            state = {'key1': {'allowed-ips': ['10.9.9.2/32'], 'latest-handshakes': ['0'], 'transfer': ['100', '200']}, 'key2': {'allowed-ips': ['10.9.9.3/32'], 'latest-handshakes': ['0'], 'transfer': ['50', '70']}}
            with patch.object(dashboard, 'read_peers', side_effect=lambda name: state if name == 'awg0' else {}):
                first = dashboard.snapshot()
                self.assertEqual(first['uplink_state'], 'no_handshake')
                self.assertEqual(len(first['users']), 2)
                self.assertEqual(first['users'][0]['name'], 'Windows')
                state['key1']['transfer'] = ['130', '230']
                self.assertEqual(dashboard.snapshot()['users'][0]['from_client'], 130)
                state['key1']['transfer'] = ['7', '9']
                last = dashboard.snapshot()['users'][0]
                self.assertEqual((last['from_client'], last['to_client']), (137, 239))

if __name__ == '__main__':
    unittest.main()
