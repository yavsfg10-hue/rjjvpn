"""Exercise copied shell manager through a fake AWG and temporary files."""
import base64
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

KEY = base64.b64encode(bytes(range(32))).decode('ascii')
OTHER = base64.b64encode(bytes(range(1,33))).decode('ascii')
MODULES = pathlib.Path(__file__).resolve().parent


@unittest.skipUnless(os.name == 'posix', 'Linux shell integration only')
class ManagerChainTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.root=pathlib.Path(self.temp.name)
        self.clients=self.root/'clients'; self.clients.mkdir(mode=0o700)
        self.meta=self.clients/'.managed'; self.meta.mkdir(mode=0o700)
        self.dir=self.root/'awg'; self.dir.mkdir(mode=0o700)
        self.conf=self.dir/'awg0.conf'
        self.conf.write_text(f'[Interface]\nListenPort = 51822\n\n# VPNMANAGER:device\n[Peer]\nPublicKey = {KEY}\nAllowedIPs = 10.99.0.4/32\n\n# other\n[Peer]\nPublicKey = {OTHER}\nAllowedIPs = 10.99.0.5/32\n'); self.conf.chmod(0o600)
        for path, data in [(self.clients/'device.conf', b'fake secret'), (self.clients/'device.png', b'fake png'), (self.meta/'device.pub', (KEY+'\n').encode()), (self.meta/'device.ip', b'10.99.0.4\n')]:
            path.write_bytes(data); path.chmod(0o600)
        (self.root/'live').write_text('10.99.0.4/32')
        helper=self.root/'fake-cli.py'
        helper.write_text('''import os, pathlib, sys
from safe_delete_runtime import check_no_pending, delete_managed_locked
root=pathlib.Path(os.environ['TEST_ROOT']); clients=root/'clients'; state=clients/'.managed'/'.deletion'; key=os.environ['TEST_KEY']
class Live:
 def address_for(self, k): return (root/'live').read_text() or None
 def address_conflicts(self, a): return self.address_for(key)==a
 def remove_exact(self, k, a):
  if self.address_for(k)!=a: raise ValueError('changed')
  (root/'live').write_text('')
 def add(self, k, a): (root/'live').write_text(a)
if sys.argv[1:]==['--check']: check_no_pending(state/'delete-journal.sqlite3')
else:
 runtime=lambda k, l: {'allowed_ips':l.address_for(k),'preshared_key_present':False,'persistent_keepalive':0}
 delete_managed_locked(sys.argv[2],clients,root/'awg'/'awg0.conf',state,Live(),lambda path:key,runtime)
 print('DELETE_OK')
''')
        shell=(MODULES/'vpn-manager.sh').read_text()
        shell=shell.replace('/etc/amnezia/amneziawg',str(self.dir)).replace('/root/vpn-clients',str(self.clients)).replace('/run/vpn-manager.lock',str(self.root/'manager.lock')).replace('/usr/bin/python3 /root/rjjvpn-dashboard/app/safe_delete_cli.py',sys.executable+' '+str(helper))
        self.script=self.root/'manager.sh'; self.script.write_text(shell); self.script.chmod(0o700)
        self.env=dict(os.environ, TEST_ROOT=str(self.root), TEST_KEY=KEY, PYTHONPATH=str(MODULES))

    def tearDown(self): self.temp.cleanup()

    def test_safe_cli_chain_removes_only_verified_managed_peer(self):
        result=subprocess.run(['bash',str(self.script),'remove-safe','device'],env=self.env,capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr); self.assertEqual(result.stdout.strip(),'DELETE_OK')
        self.assertEqual((self.root/'live').read_text(),'')
        self.assertIn(OTHER,self.conf.read_text()); self.assertNotIn(KEY,self.conf.read_text())
        self.assertFalse((self.clients/'device.conf').exists())
        self.assertEqual(len(list((self.meta/'.deletion'/'archived-profiles').glob('*/conf'))),1)

    def test_unmanaged_client_does_not_change_anything(self):
        before=self.conf.read_bytes()
        result=subprocess.run(['bash',str(self.script),'remove-safe','unknown'],env=self.env,capture_output=True,text=True,timeout=10)
        self.assertNotEqual(result.returncode,0)
        self.assertEqual(self.conf.read_bytes(),before); self.assertEqual((self.root/'live').read_text(),'10.99.0.4/32')


if __name__ == '__main__': unittest.main()
