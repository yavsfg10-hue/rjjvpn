"""Deletion coordinator for injected adapters; no system or HTTP integration.

The caller must hold the shared VPN manager lock throughout. Adapters must
durably persist the journal and backups before returning, atomically compare
and replace the server config, and make profile archive/restore idempotent.
No secret configuration content may be placed in the journal.
"""
import hashlib


class DeleteError(RuntimeError):
    def __init__(self, message, recovery_required=False):
        super().__init__(message)
        self.recovery_required = recovery_required


def digest(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def recover_delete(entry, config, live, profiles, journal):
    """Restore a pending deletion only while every observed state is expected."""
    if entry.get('kind') != 'delete' or entry.get('phase') in ('complete', 'rolled_back'):
        raise DeleteError('Invalid pending operation', True)
    required = ('id', 'public_key', 'address', 'before_hash', 'after_hash', 'backup_path', 'profile_token')
    if any(not entry.get(field) for field in required) or entry['before_hash'] == entry['after_hash']:
        raise DeleteError('Incomplete deletion journal', True)
    original = config.read_backup(entry['backup_path'])
    if digest(original) != entry['before_hash']:
        raise DeleteError('Backup checksum mismatch', True)
    current = config.read()
    current_hash = digest(current)
    if current_hash not in (entry['before_hash'], entry['after_hash']):
        raise DeleteError('Configuration changed; manual recovery required', True)
    state = live.address_for(entry['public_key'])
    if state not in (None, entry['address']):
        raise DeleteError('Live peer changed; manual recovery required', True)
    if state is None and live.address_conflicts(entry['address']):
        raise DeleteError('Address occupied; manual recovery required', True)
    if not profiles.can_restore(entry['profile_token']):
        raise DeleteError('Profile state changed; manual recovery required', True)
    profiles.restore(entry['profile_token'])
    if current_hash == entry['after_hash']:
        config.replace_if_unchanged(current, original)
    if state is None:
        live.add(entry['public_key'], entry['address'])
    if digest(config.read()) != entry['before_hash'] or live.address_for(entry['public_key']) != entry['address'] or not profiles.restored(entry['profile_token']):
        raise DeleteError('Restored state could not be verified', True)
    journal.mark_rolled_back(entry['id'])


def delete_peer(operation_id, public_key, address, candidate, config, live, profiles, journal):
    """Archive a managed profile and revoke its peer, or restore on failure.

    The caller must validate ownership, peer attributes and exact candidate
    content before calling. The journal blocks other mutations until resolved.
    """
    if journal.unfinished(): raise DeleteError('A previous operation needs recovery', True)
    original = config.read()
    if original == candidate or live.address_for(public_key) != address:
        raise DeleteError('Client state is inconsistent')
    profile_token = profiles.prepare(operation_id, public_key, address)
    backup_path = config.backup(original)
    entry = {'id': operation_id, 'kind': 'delete', 'public_key': public_key, 'address': address,
             'before_hash': digest(original), 'after_hash': digest(candidate), 'backup_path': backup_path,
             'profile_token': profile_token, 'phase': 'prepared'}
    journal.begin(entry)
    try:
        config.replace_if_unchanged(original, candidate)
        journal.advance(operation_id, 'prepared', 'config')
        live.remove_exact(public_key, address)
        journal.advance(operation_id, 'config', 'live')
        profiles.archive(profile_token)
        journal.advance(operation_id, 'live', 'archived')
        if digest(config.read()) != entry['after_hash'] or live.address_for(public_key) is not None or not profiles.archived(profile_token):
            raise DeleteError('Deletion could not be verified')
        journal.advance(operation_id, 'archived', 'complete')
    except Exception:
        try:
            pending = [item for item in journal.unfinished() if item['id'] == operation_id]
            if len(pending) != 1: raise DeleteError('Operation state is ambiguous', True)
            recover_delete(pending[0], config, live, profiles, journal)
        except Exception:
            raise DeleteError('Deletion failed; manual recovery required', True) from None
        raise DeleteError('Deletion failed; changes rolled back') from None
