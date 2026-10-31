import unittest
from pathlib import Path
import cascade
import panel_installer

class Remote:
    def __init__(self): self.files={}; self.commands=[]
    def upload(self, data, path, mode=0o600): self.files[path]=data.decode('utf-8')
    def shell(self, command, **kwargs): self.commands.append(command); return 0,'',''

class RuAutostartTests(unittest.TestCase):
    def test_cascade_start_depends_on_both_tunnels(self):
        remote=Remote()
        cascade.apply_routing(remote,'172.16.17.1/24','8.8.8.8','172.16.61.2','172.16.61.1')
        unit=remote.files['/etc/systemd/system/awg-routing.service']
        self.assertIn('After=network-online.target awg-quick@awg0.service awg-quick@awg1.service',unit)
        self.assertIn('Requires=awg-quick@awg0.service awg-quick@awg1.service',unit)
        self.assertIn('WantedBy=multi-user.target',unit)
        self.assertTrue(any('systemctl enable --now awg-quick@awg1 awg-routing' in c for c in remote.commands))
        script=remote.files['/root/awg/awg-routing.sh']
        self.assertIn('ip route replace default dev "$AWG1_IF" table "$TABLE_ID"',script)
        self.assertIn('-t nat -C POSTROUTING',script)
        self.assertIn('-t nat -A POSTROUTING',script)
    def test_dashboard_waits_for_client_tunnel(self):
        text=Path(panel_installer.__file__).read_text(encoding='utf-8')
        self.assertIn('After=network-online.target awg-quick@awg0.service',text)
        self.assertIn('Requires=awg-quick@awg0.service',text)
        self.assertIn('systemctl enable --now rjjvpn-dashboard.service',text)

if __name__=='__main__':unittest.main()
