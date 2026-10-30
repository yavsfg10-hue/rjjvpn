import base64
import unittest
from legacy_delete_plan import plan_legacy_delete

KEY = base64.b64encode(bytes(range(32))).decode('ascii')
OTHER = base64.b64encode(bytes(range(1, 33))).decode('ascii')
BLOCK = f'\n# VPNMANAGER:laptop\n[Peer]\nPublicKey = {KEY}\nAllowedIPs = 10.99.0.4/32\n'
CONFIG = '[Interface]\nListenPort = 51822\n' + BLOCK + f'\n# another\n[Peer]\nPublicKey = {OTHER}\nAllowedIPs = 10.99.0.5/32\n'
RUNTIME = {'allowed_ips': '10.99.0.4/32', 'preshared_key_present': False, 'persistent_keepalive': 0}


class LegacyDeletePlanTest(unittest.TestCase):
    def test_exact_managed_peer_only(self):
        result = plan_legacy_delete(CONFIG, 'laptop', KEY, '10.99.0.4', RUNTIME, KEY)
        self.assertNotIn('# VPNMANAGER:laptop', result['candidate'])
        self.assertIn(f'PublicKey = {OTHER}', result['candidate'])
        self.assertEqual(result['address'], '10.99.0.4/32')

    def test_unknown_or_changed_state_is_refused(self):
        cases = [
            (CONFIG, 'bad/name', KEY, '10.99.0.4', RUNTIME, KEY),
            (CONFIG, 'laptop', KEY, '10.99.0.1', RUNTIME, KEY),
            (CONFIG, 'laptop', KEY, '10.99.0.4', RUNTIME, OTHER),
            (CONFIG, 'laptop', KEY, '10.99.0.4', dict(RUNTIME, preshared_key_present=True), KEY),
            (CONFIG, 'laptop', KEY, '10.99.0.4', dict(RUNTIME, persistent_keepalive=25), KEY),
            (CONFIG + BLOCK, 'laptop', KEY, '10.99.0.4', RUNTIME, KEY),
            (CONFIG.replace('10.99.0.5/32', '10.99.0.0/24'), 'laptop', KEY, '10.99.0.4', RUNTIME, KEY),
            (CONFIG.replace(BLOCK, BLOCK + 'PersistentKeepalive = 25\n'), 'laptop', KEY, '10.99.0.4', RUNTIME, KEY),
            (CONFIG.replace('# VPNMANAGER:laptop', '# UNMANAGED:laptop'), 'laptop', KEY, '10.99.0.4', RUNTIME, KEY),
        ]
        for case in cases:
            with self.subTest(case=case[1:4]), self.assertRaises(ValueError): plan_legacy_delete(*case)


if __name__ == '__main__': unittest.main()
