import os
import pathlib
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from cascade import apply_routing, detached, write_firewall

class CaptureRemote:
    def __init__(self):
        self.uploads = {}
        self.scripts = []
    def upload(self, data, destination, mode=0o600):
        self.uploads[destination] = data.decode()
    def shell(self, script, **kwargs):
        self.scripts.append(script)
        return 0, '', ''

class ShellTemplateTests(unittest.TestCase):
    def test_generated_shells_parse_and_keep_policy_routing_sysctl(self):
        remote = CaptureRemote()
        apply_routing(remote, '172.22.41.1/24', '8.8.8.8')
        write_firewall(remote, 39800, '172.22.41.0/24', is_entry=True)
        detached(remote, 'install', "bash '/root/cascade-setup/install.sh' --yes")
        bash = r'C:\Program Files\Git\bin\bash.exe' if os.name == 'nt' else shutil.which('bash')
        if not bash or not pathlib.Path(bash).exists():
            self.skipTest('Bash is not available for syntax checks')
        for script in remote.scripts + [v for k, v in remote.uploads.items() if k.endswith('.sh')]:
            result = subprocess.run([bash, '-n'], input=script.encode('utf-8'), capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode('utf-8', 'replace'))
        self.assertIn('net.ipv4.conf.awg1.rp_filter=2', remote.uploads['/root/awg/awg-routing.sh'])
        self.assertIn('priority 10001 unreachable', remote.uploads['/root/awg/awg-routing.sh'])
        self.assertNotIn('/root/cascade-setup/domains.sh', remote.uploads)
        self.assertIn('CLIENT_DNS', '\n'.join(remote.scripts))
        cron = remote.uploads['/etc/cron.d/awg-routing-refresh']
        self.assertIn('ru-refresh.py', cron)
        self.assertNotIn('restart', cron)
        self.assertNotIn('dnsmasq', '\n'.join(remote.scripts).lower())

if __name__ == '__main__':
    unittest.main()
