import base64
import os
import pathlib
import tempfile
import unittest
from safe_delete_runtime import check_no_pending, delete_managed_locked, recover_managed_locked
from safe_delete_storage import DeletionJournal

KEY = base64.b64encode(bytes(range(32))).decode('ascii')
OTHER = base64.b64encode(bytes(range(1, 33))).decode('ascii')


class FakeLive:
    def __init__(self): self.peers = {KEY: '10.99.0.4/32'}
    def address_for(self, key): return self.peers.get(key)
    def address_conflicts(self, address): return address in self.peers.values()
    def remove_exact(self, key, address):
        if self.peers.get(key) != address: raise ValueError()
        del self.peers[key]
    def add(self, key, address):
        if key in self.peers or self.address_conflicts(address): raise ValueError()
        self.peers[key] = address


@unittest.skipUnless(all(hasattr(os, n) for n in ('geteuid', 'O_NOFOLLOW', 'O_DIRECTORY')), 'Linux only')
class RuntimeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.root=pathlib.Path(self.temp.name)
        self.clients=self.root/'clients'; self.clients.mkdir(mode=0o700)
        self.meta=self.clients/'.managed'; self.meta.mkdir(mode=0o700)
        for path, data in [(self.clients/'device.conf', b'private test placeholder'), (self.clients/'device.png', b'fake png'), (self.meta/'device.pub', (KEY+'\n').encode()), (self.meta/'device.ip', b'10.99.0.4\n')]:
            path.write_bytes(data); path.chmod(0o600)
        self.server=self.root/'server.conf'
        self.before=f'[Interface]\nListenPort = 51822\n\n# VPNMANAGER:device\n[Peer]\nPublicKey = {KEY}\nAllowedIPs = 10.99.0.4/32\n\n# other\n[Peer]\nPublicKey = {OTHER}\nAllowedIPs = 10.99.0.5/32\n'
        self.server.write_text(self.before); self.server.chmod(0o600)
        self.state=self.meta/'.deletion'; self.live=FakeLive()
        self.runtime=lambda key, live: {'allowed_ips':live.address_for(key),'preshared_key_present':False,'persistent_keepalive':0}

    def tearDown(self): self.temp.cleanup()

    def test_success_revokes_only_target_and_preserves_profile_in_archive(self):
        self.assertTrue(delete_managed_locked('device', self.clients, self.server, self.state, self.live, lambda path: KEY, self.runtime))
        self.assertIsNone(self.live.address_for(KEY))
        text=self.server.read_text(); self.assertNotIn(KEY,text); self.assertIn(OTHER,text)
        self.assertFalse((self.clients/'device.conf').exists())
        self.assertEqual(len(list((self.state/'archived-profiles').glob('*/conf'))),1)
        check_no_pending(self.state/'delete-journal.sqlite3')

    def test_key_mismatch_refuses_before_vpn_changes(self):
        with self.assertRaises(ValueError): delete_managed_locked('device', self.clients, self.server, self.state, self.live, lambda path: OTHER, self.runtime)
        self.assertEqual(self.server.read_text(),self.before); self.assertEqual(self.live.address_for(KEY),'10.99.0.4/32')
        self.assertTrue((self.clients/'device.conf').exists())

    def test_pending_journal_blocks_another_operation(self):
        self.state.mkdir(mode=0o700); journal=DeletionJournal(self.state/'delete-journal.sqlite3')
        journal.begin({'id':'first','kind':'delete','public_key':KEY,'address':'10.99.0.4/32','before_hash':'a','after_hash':'b','backup_path':'backup','profile_token':'token','phase':'prepared'})
        with self.assertRaises(ValueError): delete_managed_locked('device',self.clients,self.server,self.state,self.live,lambda path: KEY,self.runtime)
        self.assertEqual(self.server.read_text(),self.before); self.assertEqual(self.live.address_for(KEY),'10.99.0.4/32')

    def test_recovery_restores_after_crash_and_checks_peer_attributes(self):
        class CrashLive(FakeLive):
            def remove_exact(inner, key, address):
                super().remove_exact(key, address)
                raise KeyboardInterrupt()
        live=CrashLive()
        with self.assertRaises(KeyboardInterrupt): delete_managed_locked('device',self.clients,self.server,self.state,live,lambda path: KEY,self.runtime)
        self.assertTrue(recover_managed_locked(self.clients,self.server,self.state,live,self.runtime))
        self.assertEqual(self.server.read_text(),self.before); self.assertEqual(live.address_for(KEY),'10.99.0.4/32')
        self.assertTrue((self.clients/'device.conf').exists())
        check_no_pending(self.state/'delete-journal.sqlite3')


if __name__ == '__main__': unittest.main()
