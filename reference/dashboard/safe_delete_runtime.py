"""Delete a legacy managed client while the caller holds vpn-manager.lock.

This module is staged only. System paths are explicit and can be replaced by
temporary paths in tests. Failures never print profile or AWG command output.
"""
import ipaddress
import json
import os
import pathlib
import re
import sqlite3
import subprocess
from contextlib import closing

from atomic_config import AtomicConfig
from awg_adapter import Awg0Adapter
from delete_transaction import delete_peer, recover_delete
from legacy_delete_plan import plan_legacy_delete
from safe_delete_storage import DeletionJournal, FileProfiles, _protected_dir, _read_file


def load_metadata(clients, name):
    if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,31}', name): raise ValueError('Invalid name')
    meta = pathlib.Path(clients) / '.managed'
    key = _read_file(meta / (name + '.pub'), 1024).decode('ascii').strip()
    ip = _read_file(meta / (name + '.ip'), 1024).decode('ascii').strip()
    return key, ip


def profile_public_key(path, binary='/usr/bin/awg'):
    text = _read_file(path).decode('utf-8')
    section, keys = '', []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith('['): section = line.lower()
        elif section == '[interface]' and line.partition('=')[0].strip().lower() == 'privatekey':
            keys.append(line.partition('=')[2].strip())
    if len(keys) != 1: raise ValueError('Ambiguous profile')
    private = keys.pop()
    result = subprocess.run([binary, 'pubkey'], input=private+'\n', capture_output=True, text=True, timeout=5, check=True)
    return result.stdout.strip()


def runtime_attributes(key, live):
    address = live.address_for(key)
    def field(name):
        rows = {}
        for line in live._run('show', 'awg0', name).splitlines():
            parts = line.split()
            if len(parts) != 2 or parts[0] in rows: raise ValueError('Invalid runtime response')
            rows[parts[0]] = parts[1]
        if key not in rows: raise ValueError('Runtime peer missing')
        return rows[key]
    psk = field('preshared-keys')
    keepalive = field('persistent-keepalive')
    if keepalive in ('off', '0'): keepalive = 0
    elif keepalive.isdecimal(): keepalive = int(keepalive)
    else: raise ValueError('Invalid keepalive')
    return {'allowed_ips': address, 'preshared_key_present': psk != '(none)', 'persistent_keepalive': keepalive}


def check_no_pending(journal_path):
    path = pathlib.Path(journal_path)
    if not path.exists() and not path.is_symlink(): return
    _read_file(path, max_size=64*1024*1024)
    with closing(sqlite3.connect('file:' + str(path) + '?mode=ro', uri=True, timeout=10)) as db:
        if db.execute('PRAGMA quick_check').fetchone()[0] != 'ok': raise ValueError('Journal integrity failure')
        if db.execute("SELECT 1 FROM deletion_operations WHERE phase NOT IN ('complete','rolled_back') LIMIT 1").fetchone():
            raise ValueError('Pending deletion requires recovery')


def delete_managed_locked(name, clients, server_config, state, live=None, key_provider=profile_public_key, runtime_provider=runtime_attributes):
    """Run only under the same lock as vpn-manager.sh; other clients untouched."""
    clients, state = _protected_dir(clients), _protected_dir(state)
    journal_path = state / 'delete-journal.sqlite3'
    check_no_pending(journal_path)
    key, ip = load_metadata(clients, name)
    live = live or Awg0Adapter()
    config = AtomicConfig(server_config, state / 'server-backups')
    profile_key = key_provider(clients / (name + '.conf'))
    plan = plan_legacy_delete(config.read(), name, key, ip, runtime_provider(key, live), profile_key)
    profiles = FileProfiles(clients, state / 'archived-profiles', name, key, ip)
    journal = DeletionJournal(journal_path)
    import secrets
    delete_peer(secrets.token_hex(16), key, plan['address'], plan['candidate'], config, live, profiles, journal)
    return True


def recover_managed_locked(clients, server_config, state, live=None, runtime_provider=runtime_attributes):
    """Restore exactly one journalled deletion while holding the manager lock."""
    clients, state = _protected_dir(clients), _protected_dir(state)
    path = state / 'delete-journal.sqlite3'
    if not path.exists() or path.is_symlink(): raise ValueError('No deletion journal')
    _read_file(path, max_size=64*1024*1024)
    journal = DeletionJournal(path)
    entries = journal.unfinished()
    if len(entries) != 1: raise ValueError('Recovery state is ambiguous')
    entry = entries[0]
    token = entry['profile_token']
    if not re.fullmatch(r'[0-9a-f]{32}', token): raise ValueError('Invalid profile token')
    archive_root = _protected_dir(state / 'archived-profiles')
    folder = _protected_dir(archive_root / token)
    manifest = json.loads(_read_file(folder / 'manifest.json').decode('utf-8'))
    name = manifest.get('name', '')
    ip = ipaddress.ip_interface(entry['address'])
    if ip.version != 4 or ip.network.prefixlen != 32: raise ValueError('Invalid journal address')
    profiles = FileProfiles(clients, archive_root, name, entry['public_key'], str(ip.ip))
    live = live or Awg0Adapter()
    current = live.address_for(entry['public_key'])
    if current is not None:
        expected = {'allowed_ips': entry['address'], 'preshared_key_present': False, 'persistent_keepalive': 0}
        if runtime_provider(entry['public_key'], live) != expected: raise ValueError('Live peer changed')
    config = AtomicConfig(server_config, state / 'server-backups')
    recover_delete(entry, config, live, profiles, journal)
    return True
