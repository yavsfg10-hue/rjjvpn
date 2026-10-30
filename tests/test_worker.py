import base64
import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import worker

def key(n):
    return base64.b64encode(bytes([n]) * 32).decode()

class ExistingDockerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name)
        self.confpath = '/opt/amnezia/awg/awg0.conf'
        self.tablepath = '/opt/amnezia/awg/clientsTable'
        self.original = (f'[Interface]\nPrivateKey = {key(1)}\nAddress = 10.8.1.1/24\n'
                         f'ListenPort = 39349\nHeaderProtectionKey = {key(2)}\nS1 = 12\n'
                         f'\n# Existing person\n[Peer]\nPublicKey = {key(3)}\nAllowedIPs = 10.8.1.9/32')
        self.files = {self.confpath: self.original,
                      self.tablepath: json.dumps([{'clientId': key(3), 'userData': {'clientName': 'existing'}}])}
        self.calls = []
        self.fail_set = False
        self.patches = [patch.object(worker, 'ROOT', self.root),
                        patch.object(worker, 'scope_read', side_effect=lambda p, _: self.files[p]),
                        patch.object(worker, 'scope_write', side_effect=lambda p, v, _: self.files.__setitem__(p, v.rstrip())),
                        patch.object(worker, 'command', side_effect=self.command)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.temp.cleanup()

    def command(self, args, data=None, check=True):
        self.calls.append(args)
        if args[:2] == ['docker', 'inspect']:
            return json.dumps([{'NetworkSettings': {'Ports': {'39349/udp': [{'HostPort': '39349'}]}}}])
        cmd = args[4:] if args[:3] == ['docker', 'exec', '-i'] else args
        if cmd == ['awg', 'genkey']: return key(4)
        if cmd == ['awg', 'pubkey']: return key(5)
        if cmd == ['awg', 'genpsk']: return key(6)
        if cmd == ['awg', 'show', 'awg0', 'public-key']: return key(7)
        if cmd == ['awg', 'show', 'awg0', 'allowed-ips']: return key(3) + '\t10.8.1.9/32'
        if cmd == ['awg', 'show', 'awg0', 'peers']: return '\n'.join([key(3), key(5)])
        if cmd[:2] == ['awg', 'set'] and self.fail_set and cmd[-1] != 'remove':
            raise RuntimeError('simulated live peer failure')
        if cmd[:2] == ['awg', 'set'] or cmd[:2] == ['rm', '-f']:
            return ''
        raise AssertionError('Unexpected command: ' + repr(cmd))

    def create(self):
        return worker.peer('docker', '8.8.8.8', 'cascade-0123456789ab', container='amnezia-awg2')

    def test_add_preserves_existing_peers_and_app_users(self):
        result = self.create()
        self.assertTrue(self.files[self.confpath].startswith(self.original))
        self.assertIn('AllowedIPs = 10.8.1.10/32', self.files[self.confpath])
        table = json.loads(self.files[self.tablepath])
        self.assertEqual(table[0]['userData']['clientName'], 'existing')
        self.assertEqual(table[1]['clientId'], key(5))
        self.assertIn('Address = 10.8.1.10/32', result['profile'])
        self.assertIn('Endpoint = 8.8.8.8:39349', result['profile'])
        self.assertNotIn('PrivateKey = ' + key(1), result['profile'])
        self.assertFalse(any('restart' in c or 'syncconf' in c for c in self.calls))
        self.assertIn(self.confpath + '.backup-cascade-0123456789ab', self.files)

    def test_retry_uses_existing_peer_without_duplicate(self):
        first = self.create()
        count = len(json.loads(self.files[self.tablepath]))
        second = self.create()
        self.assertEqual(first, second)
        self.assertEqual(len(json.loads(self.files[self.tablepath])), count)

    def test_unknown_app_metadata_does_not_modify_config(self):
        self.files[self.tablepath] = '{}'
        with self.assertRaises(RuntimeError):
            self.create()
        self.assertEqual(self.files[self.confpath], self.original)

    def test_live_failure_restores_config_and_metadata(self):
        before_table = self.files[self.tablepath]
        self.fail_set = True
        with self.assertRaises(RuntimeError):
            self.create()
        self.assertEqual(self.files[self.confpath], self.original)
        self.assertEqual(self.files[self.tablepath], before_table)
        self.assertFalse((self.root / 'cascade-0123456789ab.conf').exists())

if __name__ == '__main__':
    unittest.main()
