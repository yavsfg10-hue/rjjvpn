"""Staged per-client switch coordinator. Adapters must hold the common manager lock.

Store and config adapters must provide durable journal and backup writes. This
module is not connected to the active panel or the real VPN.
"""
import hashlib
from pause_plan import plan_pause, plan_resume

class SwitchError(RuntimeError):
    def __init__(self, message, recovery_required=False):
        super().__init__(message)
        self.recovery_required=recovery_required

def digest(text): return hashlib.sha256(text.encode('utf-8')).hexdigest()

def switch(action, key, profile_key, config, live, store):
    if action not in ('pause','resume'): raise SwitchError('Unknown action')
    if store.pending(): raise SwitchError('Pending operation requires recovery',True)
    before=config.read(); live_state=live.snapshot()
    if action=='pause':
        if store.get(key) is not None: raise SwitchError('Already paused')
        plan=plan_pause(before,live_state,key,profile_key)
    else:
        snapshot=store.get(key)
        if snapshot is None: raise SwitchError('Not paused')
        plan=plan_resume(before,live_state,snapshot,profile_key)
    backup=config.backup(before)
    paused_snapshot={k:plan[k] for k in ('public_key','address','peer_block')} if action=='pause' else snapshot
    entry={'action':action,'public_key':key,'address':plan['address'],
           'before_hash':digest(before),'after_hash':digest(plan['config']),
           'backup':backup,'snapshot':paused_snapshot}
    store.begin(entry)
    try:
        config.replace_if_unchanged(before,plan['config'])
        if action=='pause': live.remove_exact(key,plan['address'])
        else: live.add(key,plan['address'])
        current=live.address_for(key)
        expected=None if action=='pause' else plan['address']
        if digest(config.read())!=entry['after_hash'] or current!=expected:
            raise SwitchError('State verification failed')
        store.commit(entry)
    except Exception:
        try:
            if store.pending()!=entry: raise SwitchError('Journal state is ambiguous',True)
            recover(entry,config,live,store)
        except Exception: raise SwitchError('Manual recovery required',True) from None
        raise SwitchError('Switch failed and was rolled back') from None

def recover(entry, config, live, store):
    """Restore pre-operation state; refuse if unrelated changes or IP conflicts exist."""
    original=config.read_backup(entry['backup'])
    if digest(original)!=entry['before_hash']: raise SwitchError('Invalid backup',True)
    current=config.read(); h=digest(current)
    if h not in (entry['before_hash'],entry['after_hash']): raise SwitchError('Config changed',True)
    key,address=entry['public_key'],entry['address']; existing=live.address_for(key)
    if existing not in (None,address): raise SwitchError('Peer changed',True)
    if existing is not None and live.snapshot().get(key) != {'allowed_ips':address,'preshared_key_present':False,'persistent_keepalive':0}:
        raise SwitchError('Peer attributes changed',True)
    if entry['action']=='pause':
        if existing is None and live.address_conflicts(address): raise SwitchError('Address occupied',True)
        if h==entry['after_hash']: config.replace_if_unchanged(current,original)
        if existing is None: live.add(key,address)
        expected=address
    elif entry['action']=='resume':
        if existing is not None: live.remove_exact(key,address)
        if h==entry['after_hash']: config.replace_if_unchanged(current,original)
        expected=None
    else: raise SwitchError('Unknown journal action',True)
    if digest(config.read())!=entry['before_hash'] or live.address_for(key)!=expected:
        raise SwitchError('Recovery verification failed',True)
    store.rollback(entry)
