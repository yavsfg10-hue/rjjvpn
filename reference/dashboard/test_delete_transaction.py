"""Fake-adapter tests only: no real VPN, keys, profiles, or network."""
import copy
import unittest
from delete_transaction import DeleteError, delete_peer, recover_delete


class Failure:
    def __init__(self, target=None, crash=False): self.target, self.crash, self.done = target, crash, False
    def at(self, target):
        if target == self.target and not self.done:
            self.done = True
            if self.crash: raise KeyboardInterrupt()
            raise RuntimeError('injected failure')


class Config:
    def __init__(self, failure): self.value, self.saved, self.failure = 'before', None, failure
    def read(self): return self.value
    def backup(self, text): self.saved = text; return 'backup-token'
    def read_backup(self, path): return self.saved
    def replace_if_unchanged(self, old, new):
        self.failure.at('config_before')
        if self.value != old: raise RuntimeError('changed')
        self.value = new
        self.failure.at('config_after')


class Live:
    def __init__(self, failure): self.value, self.conflict, self.failure = '10.99.0.4/32', False, failure
    def address_for(self, key): return self.value
    def address_conflicts(self, address): return self.conflict
    def remove_exact(self, key, address):
        self.failure.at('live_before')
        if self.value != address: raise RuntimeError('changed')
        self.value = None
        self.failure.at('live_after')
    def add(self, key, address):
        if self.value is not None or self.conflict: raise RuntimeError('occupied')
        self.value = address


class Profiles:
    def __init__(self, failure): self.state, self.failure = 'original', failure
    def prepare(self, operation_id, key, address): return 'profile-token'
    def can_restore(self, token): return self.state in ('original', 'archive')
    def archive(self, token):
        self.failure.at('archive_before'); self.state = 'archive'; self.failure.at('archive_after')
    def restore(self, token): self.state = 'original'
    def restored(self, token): return self.state == 'original'
    def archived(self, token): return self.state == 'archive'


class Journal:
    def __init__(self, failure): self.entry, self.failure = None, failure
    def unfinished(self):
        return [copy.deepcopy(self.entry)] if self.entry and self.entry['phase'] not in ('complete', 'rolled_back') else []
    def begin(self, entry): self.entry = copy.deepcopy(entry)
    def advance(self, identity, expected, target):
        if self.entry['id'] != identity or self.entry['phase'] != expected: raise RuntimeError('bad transition')
        self.entry['phase'] = target; self.failure.at('journal_' + target)
    def mark_rolled_back(self, identity): self.entry['phase'] = 'rolled_back'


class DeleteTransactionTest(unittest.TestCase):
    def setup_case(self, target=None, crash=False):
        failure = Failure(target, crash)
        return Config(failure), Live(failure), Profiles(failure), Journal(failure)

    def operate(self, items):
        config, live, profiles, journal = items
        return delete_peer('operation-1', 'test-public-key', '10.99.0.4/32', 'after', config, live, profiles, journal)

    def assert_original(self, items):
        config, live, profiles, journal = items
        self.assertEqual((config.value, live.value, profiles.state, journal.entry['phase']), ('before', '10.99.0.4/32', 'original', 'rolled_back'))

    def test_success_requires_verified_config_peer_and_archive(self):
        items = self.setup_case(); self.operate(items)
        config, live, profiles, journal = items
        self.assertEqual((config.value, live.value, profiles.state, journal.entry['phase']), ('after', None, 'archive', 'complete'))

    def test_errors_before_and_after_side_effects_are_compensated(self):
        for stage in ['config_before', 'config_after', 'journal_config', 'live_before', 'live_after', 'journal_live', 'archive_before', 'archive_after', 'journal_archived']:
            with self.subTest(stage=stage):
                items = self.setup_case(stage)
                with self.assertRaises(DeleteError) as error: self.operate(items)
                self.assertFalse(error.exception.recovery_required)
                self.assert_original(items)

    def test_crash_at_each_step_can_be_recovered(self):
        for stage in ['config_before', 'config_after', 'journal_config', 'live_before', 'live_after', 'journal_live', 'archive_before', 'archive_after', 'journal_archived']:
            with self.subTest(stage=stage):
                items = self.setup_case(stage, crash=True)
                with self.assertRaises(KeyboardInterrupt): self.operate(items)
                config, live, profiles, journal = items
                recover_delete(journal.unfinished()[0], config, live, profiles, journal)
                self.assert_original(items)

    def test_external_change_blocks_recovery_without_overwriting_it(self):
        items = self.setup_case('live_after', crash=True)
        with self.assertRaises(KeyboardInterrupt): self.operate(items)
        config, live, profiles, journal = items; config.value = 'someone-else-changed-this'
        with self.assertRaises(DeleteError) as error: recover_delete(journal.unfinished()[0], config, live, profiles, journal)
        self.assertTrue(error.exception.recovery_required)
        self.assertEqual(config.value, 'someone-else-changed-this')
        self.assertIsNone(live.value)

    def test_occupied_address_blocks_recovery(self):
        items = self.setup_case('live_after', crash=True)
        with self.assertRaises(KeyboardInterrupt): self.operate(items)
        config, live, profiles, journal = items; live.conflict = True
        with self.assertRaises(DeleteError): recover_delete(journal.unfinished()[0], config, live, profiles, journal)
        self.assertIsNone(live.value)
        self.assertEqual(config.value, 'after')


if __name__ == '__main__': unittest.main()
