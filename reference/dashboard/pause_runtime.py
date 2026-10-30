"""Staged managed-client switch runtime; no action until called explicitly."""
import ipaddress
import pathlib
from atomic_config import AtomicConfig
from awg_adapter import Awg0Adapter
from peer_model import validate_key
from safe_delete_runtime import check_no_pending, profile_public_key, runtime_attributes
from safe_delete_storage import _protected_dir, _read_file
from pause_store import SwitchStore
from pause_transaction import switch, recover

class PauseLive(Awg0Adapter):
 def __init__(self,key): super().__init__();self.key=key
 def remove_exact(self,key,address):
  expected={'allowed_ips':address,'preshared_key_present':False,'persistent_keepalive':0}
  if runtime_attributes(key,self)!=expected: raise ValueError('Peer attributes changed')
  return super().remove_exact(key,address)
 def snapshot(self):
  result={k:{'allowed_ips':', '.join(str(n) for n in nets)} for k,nets in self.peers().items()}
  if self.key in result: result[self.key]=runtime_attributes(self.key,self)
  return result

def find_profile(key, roots, key_reader=profile_public_key):
 validate_key(key)
 matches=[]
 for root in roots:
  root=pathlib.Path(root)
  for path in sorted(root.glob('*.conf')):
   if path.name in ('awg0.conf','awg1.conf'): continue
   public=key_reader(path)
   if public != key: continue
   text=_read_file(path).decode('utf-8'); section=''; addresses=[]
   for line in text.splitlines():
    line=line.strip()
    if line.startswith('['): section=line.lower()
    elif section=='[interface]' and line.partition('=')[0].strip().lower()=='address': addresses.append(line.partition('=')[2].strip())
   if len(addresses)!=1: raise ValueError('Ambiguous profile address')
   ipv4=[ipaddress.ip_interface(x.strip()) for x in addresses[0].split(',') if ':' not in x]
   if len(ipv4)!=1 or ipv4[0].network.prefixlen!=32: raise ValueError('Unsupported profile address')
   matches.append((path,str(ipv4[0])))
 if len(matches)!=1: raise ValueError('Profile missing or ambiguous')
 return matches[0]

def run_switch(action,key,clients,configs,state,server_config,live=None,key_reader=profile_public_key):
 key=validate_key(key)
 state=_protected_dir(state); check_no_pending(state/'delete-journal.sqlite3')
 store=SwitchStore(state/'pause'/'state.sqlite3')
 if store.pending(): raise ValueError('Pending switch requires recovery')
 profile,address=find_profile(key,(clients,configs),key_reader)
 live=live or PauseLive(key)
 record=store.get(key)
 if action=='resume' and (not record or record['address']!=address): raise ValueError('Profile address mismatch')
 if action=='pause':
  current=live.snapshot()
  if key not in current or current[key]['allowed_ips']!=address: raise ValueError('Profile address mismatch')
 config=AtomicConfig(server_config,state/'server-backups')
 switch(action,key,key,config,live,store)
 return True

def recover_pending(state,server_config,live=None):
 state=_protected_dir(state);check_no_pending(state/'delete-journal.sqlite3')
 store=SwitchStore(state/'pause'/'state.sqlite3');entry=store.pending()
 if not entry: raise ValueError('No pending switch')
 config=AtomicConfig(server_config,state/'server-backups')
 recover(entry,config,live or PauseLive(entry['public_key']),store)
