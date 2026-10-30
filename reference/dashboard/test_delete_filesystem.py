"""Linux temporary-file integration; live AmneziaWG is replaced with a fake."""
import os
import pathlib
import tempfile
import unittest
from atomic_config import AtomicConfig
from delete_transaction import delete_peer, recover_delete
from safe_delete_storage import DeletionJournal, FileProfiles


class FakeLive:
    def __init__(self, crash=False): self.peer='10.99.0.4/32'; self.crash=crash
    def address_for(self, key): return self.peer
    def address_conflicts(self, address): return False
    def remove_exact(self, key, address):
        if self.peer != address: raise ValueError('peer changed')
        self.peer = None
        if self.crash: raise KeyboardInterrupt()
    def add(self, key, address):
        if self.peer is not None: raise ValueError('peer exists')
        self.peer = address


@unittest.skipUnless(all(hasattr(os, n) for n in ('geteuid', 'O_NOFOLLOW', 'O_DIRECTORY')), 'Linux-only filesystem adapter')
class FilesystemIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); root=pathlib.Path(self.temp.name)
        self.clients=root/'clients'; self.clients.mkdir(mode=0o700)
        self.meta=self.clients/'.managed'; self.meta.mkdir(mode=0o700)
        self.config_path=root/'server.conf'; self.config_path.write_text('before'); self.config_path.chmod(0o600)
        for path, data in [(self.clients/'test.conf', b'conf-data'), (self.clients/'test.png', b'png-data'), (self.meta/'test.pub', b'key\n'), (self.meta/'test.ip', b'10.99.0.4\n')]:
            path.write_bytes(data); path.chmod(0o600)
        self.config=AtomicConfig(self.config_path,root/'backups')
        self.profiles=FileProfiles(self.clients,root/'archive','test','key','10.99.0.4')
        self.journal=DeletionJournal(root/'journal.sqlite')

    def tearDown(self): self.temp.cleanup()

    def test_delete_moves_profiles_to_recoverable_archive(self):
        live=FakeLive()
        delete_peer('op', 'key', '10.99.0.4/32', 'after', self.config, live, self.profiles, self.journal)
        self.assertEqual(self.config_path.read_text(), 'after'); self.assertIsNone(live.peer)
        self.assertFalse((self.clients/'test.conf').exists()); self.assertFalse((self.meta/'test.pub').exists())
        self.assertFalse(self.journal.unfinished())

    def test_recover_after_crash_uses_persisted_journal_and_backups(self):
        live=FakeLive(crash=True)
        with self.assertRaises(KeyboardInterrupt):
            delete_peer('op', 'key', '10.99.0.4/32', 'after', self.config, live, self.profiles, self.journal)
        reopened=DeletionJournal(self.journal.path)
        recover_delete(reopened.unfinished()[0], self.config, live, self.profiles, reopened)
        self.assertEqual(self.config_path.read_text(), 'before'); self.assertEqual(live.peer, '10.99.0.4/32')
        self.assertEqual((self.clients/'test.conf').read_bytes(), b'conf-data'); self.assertFalse(reopened.unfinished())


if __name__ == '__main__': unittest.main()
