import unittest
from pause_transaction import switch, SwitchError
from test_pause_plan import K1,K2,CONFIG,LIVE

class Config:
 def __init__(self):self.text=CONFIG;self.saved={}
 def read(self):return self.text
 def backup(self,data):self.saved['backup']=data;return 'backup'
 def read_backup(self,name):return self.saved[name]
 def replace_if_unchanged(self,expected,value):
  if self.text!=expected:raise RuntimeError('conflict')
  self.text=value
class Live:
 def __init__(self):self.peers={k:dict(v) for k,v in LIVE.items()};self.fail=False
 def snapshot(self):return dict(self.peers)
 def address_for(self,key):return self.peers[key]['allowed_ips'] if key in self.peers else None
 def address_conflicts(self,address):return any(v['allowed_ips']==address for v in self.peers.values())
 def remove_exact(self,key,address):
  if self.address_for(key)!=address:raise RuntimeError()
  del self.peers[key]
  if self.fail:self.fail=False;raise RuntimeError('after mutation')
 def add(self,key,address):
  if self.address_conflicts(address):raise RuntimeError()
  self.peers[key]={'allowed_ips':address,'preshared_key_present':False,'persistent_keepalive':0}
  if self.fail:self.fail=False;raise RuntimeError('after mutation')
class Store:
 def __init__(self):self.entries={};self.journal=None
 def pending(self):return self.journal
 def get(self,key):return self.entries.get(key)
 def begin(self,entry):self.journal=entry
 def commit(self,entry):
  if entry['action']=='pause':self.entries[entry['public_key']]=entry['snapshot']
  else:self.entries.pop(entry['public_key'])
  self.journal=None
 def rollback(self,entry):self.journal=None
class TransactionTest(unittest.TestCase):
 def test_pause_resume(self):
  c,l,s=Config(),Live(),Store();switch('pause',K1,K1,c,l,s)
  self.assertIsNone(l.address_for(K1));self.assertEqual(l.address_for(K2),'10.99.0.3/32');self.assertIsNotNone(s.get(K1));self.assertNotIn('config',s.get(K1))
  switch('resume',K1,K1,c,l,s);self.assertEqual(l.address_for(K1),'10.99.0.2/32');self.assertIsNone(s.get(K1))
 def test_pause_failure_restores_exact_original(self):
  c,l,s=Config(),Live(),Store();l.fail=True
  with self.assertRaises(SwitchError) as ex:switch('pause',K1,K1,c,l,s)
  self.assertFalse(ex.exception.recovery_required);self.assertEqual(c.read(),CONFIG);self.assertEqual(l.address_for(K1),'10.99.0.2/32');self.assertIsNone(s.pending())
 def test_resume_failure_leaves_client_paused(self):
  c,l,s=Config(),Live(),Store();switch('pause',K1,K1,c,l,s);before=c.read();l.fail=True
  with self.assertRaises(SwitchError) as ex:switch('resume',K1,K1,c,l,s)
  self.assertFalse(ex.exception.recovery_required);self.assertEqual(c.read(),before);self.assertIsNone(l.address_for(K1));self.assertIsNotNone(s.get(K1))
 def test_pending_blocks_new_operations(self):
  c,l,s=Config(),Live(),Store();s.journal={'id':'unfinished'}
  with self.assertRaises(SwitchError) as ex:switch('pause',K1,K1,c,l,s)
  self.assertTrue(ex.exception.recovery_required);self.assertEqual(c.read(),CONFIG)
if __name__=='__main__':unittest.main()
