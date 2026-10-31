import unittest
from unittest.mock import patch
import cascade

class Remote:
    def __init__(self): self.calls=[]; self.uploads=[]
    def shell(self,script,**kwargs): self.calls.append(script); return (0,'','')
    def upload(self,data,path,mode=0o600): self.uploads.append((path,data.decode(),mode))

class ExitBootTest(unittest.TestCase):
    def test_narrow_rule_and_boot_order(self):
        remote=Remote(); cascade.configure_exit_boot(remote,'172.16.61.0/24')
        files={path:data for path,data,mode in remote.uploads}
        script=files['/usr/local/sbin/rjjvpn-exit-nat']
        unit=files['/etc/systemd/system/rjjvpn-exit-nat.service']
        self.assertIn('-C POSTROUTING -s 172.16.61.0/24',script)
        self.assertIn('-A POSTROUTING -s 172.16.61.0/24',script)
        self.assertIn('route get 1.1.1.1',script)
        self.assertIn('Requires=awg-quick@awg0.service',unit)
        self.assertIn('After=network-online.target awg-quick@awg0.service',unit)
        self.assertIn('systemctl enable awg-quick@awg0.service rjjvpn-exit-nat.service',remote.calls[-1])
        self.assertNotIn('restart',remote.calls[-1])
    def test_rejects_invalid_network_before_remote_changes(self):
        for network in ('0.0.0.0/0','8.8.8.0/24','172.16.61.1/24','10.0.0.0/24;reboot'):
            remote=Remote()
            with self.assertRaises(ValueError): cascade.configure_exit_boot(remote,network)
            self.assertEqual(remote.calls,[]);self.assertEqual(remote.uploads,[])
if __name__=='__main__': unittest.main()
