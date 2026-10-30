import base64
import unittest
from pause_plan import plan_pause, plan_resume
from peer_model import ConfigError,parse_peers

K1=base64.b64encode(b'A'*32).decode(); K2=base64.b64encode(b'B'*32).decode()
CONFIG=f'[Interface]\nPrivateKey = irrelevant\n\n[Peer]\nPublicKey = {K1}\nAllowedIPs = 10.99.0.2/32\n\n[Peer]\nPublicKey = {K2}\nAllowedIPs = 10.99.0.3/32\n'
LIVE={K1:{'allowed_ips':'10.99.0.2/32','preshared_key_present':False,'persistent_keepalive':0},K2:{'allowed_ips':'10.99.0.3/32','preshared_key_present':False,'persistent_keepalive':0}}
class PausePlanTest(unittest.TestCase):
 def test_pause_and_resume_preserves_other_peers(self):
  p=plan_pause(CONFIG,LIVE,K1,K1); self.assertEqual([x.public_key for x in parse_peers(p['config'])[1]],[K2])
  r=plan_resume(p['config'],{K2:LIVE[K2]},p,K1); self.assertEqual({x.public_key for x in parse_peers(r['config'])[1]},{K1,K2}); self.assertIn(f'PublicKey = {K2}\nAllowedIPs = 10.99.0.3/32',r['config'])
 def test_manager_markers_stay_with_the_correct_peer(self):
  text=f'[Interface]\nPrivateKey = irrelevant\n\n# VPNMANAGER:one\n[Peer]\nPublicKey = {K1}\nAllowedIPs = 10.99.0.2/32\n\n# VPNMANAGER:two\n[Peer]\nPublicKey = {K2}\nAllowedIPs = 10.99.0.3/32\n'
  p=plan_pause(text,LIVE,K1,K1)
  self.assertNotIn('# VPNMANAGER:one',p['config']);self.assertIn(f'# VPNMANAGER:two\n[Peer]\nPublicKey = {K2}',p['config'])
  r=plan_resume(p['config'],{K2:LIVE[K2]},p,K1)
  self.assertIn(f'# VPNMANAGER:one\n[Peer]\nPublicKey = {K1}',r['config']);self.assertIn(f'# VPNMANAGER:two\n[Peer]\nPublicKey = {K2}',r['config'])
 def test_foreign_or_complex_peers_refused(self):
  with self.assertRaises(ConfigError): plan_pause(CONFIG,LIVE,K1,K2)
  bad=dict(LIVE);bad[K1]=dict(LIVE[K1],preshared_key_present=True)
  with self.assertRaises(ConfigError): plan_pause(CONFIG,bad,K1,K1)
  with self.assertRaises(ConfigError): plan_pause(CONFIG.replace('AllowedIPs = 10.99.0.2/32','AllowedIPs = 10.99.0.2/32, fd00::2/128'),LIVE,K1,K1)
 def test_resume_refuses_address_reuse_and_bad_snapshot(self):
  p=plan_pause(CONFIG,LIVE,K1,K1)
  with self.assertRaises(ConfigError): plan_resume(p['config'],{K2:{'allowed_ips':'10.99.0.2/32'}},p,K1)
  altered=dict(p,peer_block=p['peer_block']+'PresharedKey = wrong\n')
  with self.assertRaises(ConfigError): plan_resume(p['config'],{K2:LIVE[K2]},altered,K1)

if __name__=='__main__':unittest.main()
