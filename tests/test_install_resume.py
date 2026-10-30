import pathlib
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from cascade import install_awg

class RebootRemote:
    host = '8.8.8.8'
    port = 2222
    def __init__(self):
        self.boot = 'boot-a'
        self.uploads = []
        self.polls = iter([
            'boot-a\n1\nREBOOT_REQUESTED\n',
            'boot-b\nRUNNING\n',
            'boot-b\n1\nREBOOT_REQUESTED\n',
            'boot-c\nRUNNING\n',
            'boot-c\n0\nCOMPLETE\n',
        ])
    def upload(self, data, path, mode=0o600):
        self.uploads.append((path, data.decode()))
    def shell(self, script, **kwargs):
        if script.strip() == 'cat /proc/sys/kernel/random/boot_id':
            return 0, self.boot + '\n', ''
        if 'echo COMPLETE' in script:
            result = next(self.polls)
            self.boot = result.splitlines()[0]
            return 0, result, ''
        return 0, '', ''

class ResumeTests(unittest.TestCase):
    def test_successful_reboot_exit_code_one_is_not_install_failure(self):
        remote = RebootRemote()
        with patch('cascade.time.sleep'), patch('builtins.print'):
            install_awg(remote, {'installations': []}, '172.16.17.1/24', 39743, '3.1')
        jobs = [text for path, text in remote.uploads if path.endswith('/install.sh') and '--yes' in text]
        self.assertEqual(len(jobs), 3)
        self.assertIn('--ssh-port=2222', jobs[0])
        self.assertIn('--no-tweaks', jobs[0])
        self.assertNotIn('--uninstall', '\n'.join(jobs))

    def test_existing_native_installation_is_not_reinstalled_when_reused(self):
        remote = RebootRemote()
        install_awg(remote, {}, '172.16.17.1/24', 39743, '3.1', reuse=True)
        self.assertEqual(remote.uploads, [])

if __name__ == '__main__':
    unittest.main()
