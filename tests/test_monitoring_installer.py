import unittest
from monitoring_installer import install_monitoring

class Key:
    def get_name(self): return 'ssh-ed25519'
    def get_base64(self): return 'HOSTKEY'
class Transport:
    def get_remote_server_key(self): return Key()
class Client:
    def get_transport(self): return Transport()
class Remote:
    def __init__(self, conflict=False): self.calls=[]; self.uploads=[]; self.client=Client(); self.conflict=conflict; self.port=2222
    def shell(self, script, **kwargs):
        self.calls.append(script)
        if self.conflict: raise RuntimeError('conflict')
        return 0, '', ''
    def upload(self, data, path, mode=0o600): self.uploads.append((path,data,mode))
    def read(self, path): return b'ssh-ed25519 QUJDRA== monitoring\n'
class MonitoringInstallerTest(unittest.TestCase):
    def test_restricted_key_pins_previously_verified_host(self):
        entry, exit_server = Remote(), Remote()
        install_monitoring(entry, exit_server, '10.44.0.2', '10.44.0.1')
        auth = next(data.decode() for path,data,mode in exit_server.uploads if path.endswith('authorized_keys'))
        self.assertIn('restrict,from="10.44.0.2",command=',auth)
        self.assertIn('rjjvpn-fi-metrics.py',auth)
        hosts = next(data.decode() for path,data,mode in entry.uploads if path.endswith('fi_known_hosts'))
        self.assertEqual(hosts,'[10.44.0.1]:2222 ssh-ed25519 HOSTKEY\n')
        self.assertIn('StrictHostKeyChecking=yes','\n'.join(entry.calls))
        self.assertIn('-p 2222','\n'.join(entry.calls))
        self.assertIn('ufw allow in on awg0 from 10.44.0.2 to 10.44.0.1 port 2222 proto tcp','\n'.join(exit_server.calls))
    def test_conflicting_account_stops_before_key_or_upload(self):
        entry, exit_server = Remote(), Remote(conflict=True)
        with self.assertRaises(RuntimeError): install_monitoring(entry, exit_server, '10.44.0.2', '10.44.0.1')
        self.assertFalse(entry.calls); self.assertFalse(entry.uploads); self.assertFalse(exit_server.uploads)
    def test_public_tunnel_address_rejected(self):
        with self.assertRaises(ValueError): install_monitoring(Remote(), Remote(), '8.8.8.8', '10.44.0.1')

if __name__ == '__main__': unittest.main()
