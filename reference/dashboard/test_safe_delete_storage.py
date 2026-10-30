import os
import pathlib
import tempfile
import unittest
from safe_delete_storage import DeletionJournal, FileProfiles


class JournalTest(unittest.TestCase):
    def test_pending_operation_survives_reopen_and_blocks_other_deletions(self):
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / 'operations.sqlite3'
            journal = DeletionJournal(path)
            entry = {'id':'one', 'kind':'delete', 'public_key':'public', 'address':'10.99.0.4/32', 'before_hash':'before', 'after_hash':'after', 'backup_path':'backup', 'profile_token':'token', 'phase':'prepared'}
            journal.begin(entry); journal.advance('one', 'prepared', 'config')
            reopened = DeletionJournal(path)
            self.assertEqual(reopened.unfinished()[0]['phase'], 'config')
            with self.assertRaises(ValueError): reopened.begin(dict(entry, id='two'))
            reopened.mark_rolled_back('one')
            reopened.begin(dict(entry, id='two'))
            self.assertEqual(reopened.unfinished()[0]['id'], 'two')


@unittest.skipUnless(all(hasattr(os, name) for name in ('geteuid', 'O_NOFOLLOW', 'O_DIRECTORY')), 'Linux-only secure file operations')
class ProfilesTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.root = pathlib.Path(self.temp.name)
        self.clients = self.root / 'clients'; self.clients.mkdir(mode=0o700)
        self.meta = self.clients / '.managed'; self.meta.mkdir(mode=0o700)
        self.archive = self.root / 'archive'; self.archive.mkdir(mode=0o700)
        self.contents = {'conf': b'private test placeholder', 'pub': b'public-test\n', 'ip': b'10.99.0.4\n', 'png': b'test-only-png'}
        for kind, data in self.contents.items():
            path = (self.meta if kind in ('pub', 'ip') else self.clients) / ('laptop.' + kind)
            path.write_bytes(data); path.chmod(0o600)
        self.profiles = FileProfiles(self.clients, self.archive, 'laptop', 'public-test', '10.99.0.4')

    def tearDown(self): self.temp.cleanup()

    def test_archive_and_restore_preserve_bytes(self):
        token = self.profiles.prepare('operation', 'public-test', '10.99.0.4/32')
        self.profiles.archive(token); self.assertTrue(self.profiles.archived(token))
        self.profiles.restore(token); self.assertTrue(self.profiles.restored(token))
        for kind, data in self.contents.items():
            path = (self.meta if kind in ('pub', 'ip') else self.clients) / ('laptop.' + kind)
            self.assertEqual(path.read_bytes(), data)

    def test_partial_archive_restores_and_foreign_file_blocks_restore(self):
        token = self.profiles.prepare('operation', 'public-test', '10.99.0.4/32')
        original = self.clients / 'laptop.conf'; original.unlink()
        self.profiles.restore(token); self.assertEqual(original.read_bytes(), self.contents['conf'])
        original.write_bytes(b'changed by someone else')
        self.assertFalse(self.profiles.can_restore(token))
        with self.assertRaises(ValueError): self.profiles.restore(token)
        self.assertEqual(original.read_bytes(), b'changed by someone else')

    def test_refuses_symlink_profile(self):
        original = self.clients / 'laptop.conf'; original.unlink()
        original.symlink_to(self.root / 'foreign')
        with self.assertRaises(OSError): self.profiles.prepare('operation', 'public-test', '10.99.0.4/32')


if __name__ == '__main__': unittest.main()
