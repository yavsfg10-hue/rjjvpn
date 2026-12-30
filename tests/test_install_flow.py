import base64
import pathlib
import tempfile
import sys
import types
import unittest
from unittest.mock import patch
import cascade

K=base64.b64encode(bytes(range(32))).decode()
PROFILE=f'[Interface]\nPrivateKey = {K}\nAddress = 172.16.61.2/32\n[Peer]\nPublicKey = {K}\nEndpoint = 8.8.8.8:39743\nAllowedIPs = 0.0.0.0/0, ::/0\n'
INV=dict(os='ubuntu',version='24.04',arch='x86_64',kernel='6.8.0',public_ip='',public_on_interface=True,
         installations=[],containers=[],services=[],existing_awg1=False,routing_conflict=False,managed_run=False,
         occupied_paths=[],networks=[],used_ports=[],ipv6_disabled=False,owner_run_id=None)
class Remote:
    def __init__(self, host,port,username,password,known_hosts):
        self.host=host;self.port=port;self.inv_count=0;self.writes=[]
    def connect(self): pass
    def close(self): pass
    def upload(self,data,path,mode=0o600): self.writes.append(path)
    def shell(self,*args,**kwargs): return 0,'',''
    def read(self,path): return ('[Interface]\nDNS = 1.1.1.1\n').encode()
    def worker(self,action,**kwargs):
        if action=='peer': return {'profile':PROFILE}
        self.inv_count+=1
        if self.inv_count>1:
            return dict(INV,public_ip=self.host,installations=[dict(kind='native',address='172.16.61.1/24',generation='3.1',port=39743,managed=True)])
        return dict(INV,public_ip=self.host)

class FlowTest(unittest.TestCase):
    def test_single_run_reaches_both_server_monitoring(self):
        addresses=[({'host':'9.9.9.9','port':22,'username':'root'},'x'),({'host':'8.8.8.8','port':22,'username':'root'},'y')]
        with patch.dict(sys.modules, {'paramiko':types.ModuleType('paramiko')}), tempfile.TemporaryDirectory() as d, patch.object(cascade,'BASE',pathlib.Path(d)), patch.object(cascade,'Remote',Remote), patch.object(cascade,'private_directory',lambda p:p.mkdir(parents=True,exist_ok=True)), patch.object(cascade,'ask_host',side_effect=addresses), patch.object(cascade,'install_worker'), patch.object(cascade,'install_awg'), patch.object(cascade,'write_firewall'), patch.object(cascade,'configure_exit_boot') as exit_boot, patch.object(cascade,'apply_routing') as routing, patch.object(cascade,'verify',return_value='ok'), patch.object(cascade,'install_panel',return_value='http://172.16.17.1:8765') as panel, patch.object(cascade,'install_monitoring') as monitoring, patch.object(cascade.getpass,'getpass',return_value='test-only-strong-password'), patch('builtins.input',side_effect=['ТЕСТ','УСТАНОВИТЬ']), patch('builtins.print'):
            self.assertEqual(cascade.main(['--experimental-install']),None)
            self.assertEqual(routing.call_args.args[-2:],('172.16.61.2','172.16.61.1'))
            self.assertEqual(monitoring.call_args.args[-2:],('172.16.61.2','172.16.61.1'))
            panel.assert_called_once()
            self.assertTrue(panel.call_args.kwargs['enable_create'])
            exit_boot.assert_called_once()
            self.assertEqual(exit_boot.call_args.args[-1], '172.16.61.0/24')

    def test_existing_service_aborts_before_installation(self):
        class BusyRemote(Remote):
            def worker(self,action,**kwargs):
                result=super().worker(action,**kwargs)
                if action=='inventory': result['services']=['nginx.service']
                return result
        addresses=[({'host':'9.9.9.9','port':22,'username':'root'},'x'),({'host':'8.8.8.8','port':22,'username':'root'},'y')]
        with patch.dict(sys.modules, {'paramiko':types.ModuleType('paramiko')}), tempfile.TemporaryDirectory() as d, patch.object(cascade,'BASE',pathlib.Path(d)), patch.object(cascade,'Remote',BusyRemote), patch.object(cascade,'private_directory',lambda p:p.mkdir(parents=True,exist_ok=True)), patch.object(cascade,'ask_host',side_effect=addresses), patch.object(cascade,'install_worker'), patch.object(cascade,'install_awg') as install, patch('builtins.input',return_value='ТЕСТ'), patch('builtins.print'):
            with self.assertRaises(ValueError): cascade.main(['--experimental-install'])
            install.assert_not_called()

if __name__=='__main__': unittest.main()
