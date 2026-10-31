import importlib.util,json,subprocess,unittest
from pathlib import Path
from unittest.mock import patch
import cascade
from config import tunnel_config

path=Path(cascade.__file__).parent/'assets'/'entry-boot-guard.py'
spec=importlib.util.spec_from_file_location('entry_guard',path)
guard=importlib.util.module_from_spec(spec);spec.loader.exec_module(guard)

class FakeIP:
 def __init__(self):self.rules=[];self.writes=[]
 def __call__(self,args):
  if args==['ip','-j','-4','rule','show']:return json.dumps(self.rules)
  if args[:5]==['ip','-4','rule','add','priority']:
   self.rules.append({'priority':9999,'src':'172.16.17.0','srclen':24,'action':'unreachable'});self.writes.append('add');return ''
  if args[:5]==['ip','-4','rule','del','priority']:
   self.rules=[];self.writes.append('del');return ''
  raise AssertionError(args)
class Remote:
 def __init__(self):self.files={};self.commands=[]
 def upload(self,data,path,mode=0o600):self.files[path]=data.decode()
 def shell(self,script,**kwargs):self.commands.append(script);return 0,'',''

class GuardTests(unittest.TestCase):
 def setUp(self):
  self.ip=FakeIP();self.p=patch.object(guard,'command',self.ip);self.p.start();self.addCleanup(self.p.stop)
 def test_guard_blocks_until_explicit_release_and_is_idempotent(self):
  guard.change('ensure','172.16.17.0/24');guard.change('ensure','172.16.17.0/24')
  self.assertEqual(self.ip.writes,['add']);self.assertEqual(self.ip.rules[0]['action'],'unreachable')
  guard.change('release','172.16.17.0/24');guard.change('release','172.16.17.0/24')
  self.assertEqual(self.ip.writes,['add','del'])
 def test_conflicting_priority_is_not_overwritten_or_removed(self):
  self.ip.rules=[{'priority':9999,'src':'all','table':'main'}]
  for action in ('ensure','release'):
   with self.assertRaises(ValueError):guard.change(action,'172.16.17.0/24')
  self.assertEqual(self.ip.writes,[])
 def test_invalid_subnet_does_not_touch_rules(self):
  for subnet in ('0.0.0.0/0','8.8.8.0/24','10.0.0.1/24','10.0.0.0/8'):
   with self.assertRaises(ValueError):guard.change('ensure',subnet)
  self.assertEqual(self.ip.writes,[])
 def test_failed_rule_insert_never_reports_ready(self):
  with patch.object(guard,'command',side_effect=lambda args: '[]' if 'show' in args else ''):
   with self.assertRaises(ValueError):guard.change('ensure','172.16.17.0/24')
 def test_generated_units_guard_before_awg_and_release_last(self):
  remote=Remote();cascade.apply_routing(remote,'172.16.17.1/24','8.8.8.8','172.16.61.2','172.16.61.1')
  unit=remote.files['/etc/systemd/system/rjjvpn-entry-boot-guard.service']
  drop=remote.files['/etc/systemd/system/awg-quick@awg0.service.d/10-rjjvpn-boot-guard.conf']
  routing=remote.files['/root/awg/awg-routing.sh']
  self.assertIn('Before=awg-quick@awg0.service',unit)
  self.assertIn('ensure 172.16.17.0/24',unit)
  self.assertIn('Requires=rjjvpn-entry-boot-guard.service',drop)
  self.assertTrue(routing.rstrip().endswith('entry-boot-guard.py release 172.16.17.0/24'))
  self.assertIn('ip -4 route replace 172.16.61.1/32',routing)
  self.assertIn('iptables -C FORWARD -i awg0',routing)
  self.assertIn('iptables -C FORWARD -i "$AWG1_IF"',routing)
  self.assertIn('if valid_ru_zone "$RU_ZONE"; then',routing)
  self.assertIn('valid_ru_zone "$RU_ZONE" ||',routing)
  self.assertIn('systemctl enable awg-quick@awg0.service','\n'.join(remote.commands))
 def test_invalid_monitor_address_causes_no_remote_changes(self):
  remote=Remote()
  with self.assertRaises(ValueError):cascade.apply_routing(remote,'172.16.17.1/24','8.8.8.8','1.1.1.1','172.16.61.1')
  self.assertFalse(remote.files);self.assertFalse(remote.commands)
if __name__=='__main__':unittest.main()
