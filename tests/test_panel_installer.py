import pathlib
import unittest

from panel_installer import FILES, install_panel, panel_settings, render_unit


class FakeRemote:
    def __init__(self, conflict=False): self.conflict=conflict;self.scripts=[];self.uploads=[]
    def shell(self, script, **kwargs):
        self.scripts.append(script)
        if self.conflict: raise RuntimeError('existing destination')
        return 0,'',''
    def upload(self, data, path, mode=0o600): self.uploads.append((path,data,mode))


class PanelInstallerTest(unittest.TestCase):
    def test_unit_tracks_selected_private_network_and_disables_create_by_default(self):
        unit=render_unit('172.22.41.1/24')
        self.assertIn('RJJV_VPN_IP=172.22.41.1',unit)
        self.assertIn('RJJV_VPN_CIDR=172.22.41.0/24',unit)
        self.assertIn('RJJV_BIND=172.22.41.1',unit)
        self.assertIn('RJJV_ENABLE_CREATE=0',unit)
        self.assertIn('RJJV_METRICS_PORT=2222',render_unit('172.22.41.1/24',metrics_port=2222))
        with self.assertRaises(ValueError): render_unit('172.22.41.1/24',metrics_port=65536)
        self.assertNotIn('0.0.0.0',unit)
        for value in ('8.8.8.8/24','192.168.1.1/16','127.0.0.1/24'):
            with self.subTest(value=value),self.assertRaises(ValueError):panel_settings(value)

    def test_management_probe_requires_a_matching_profile(self):
        remote = FakeRemote()
        install_panel(remote, '172.16.17.1/24', 'test-only-Password-123', enable_create=True)
        self.assertIn('RJJV_ENABLE_CREATE=1',
                      next(data.decode() for path,data,_ in remote.uploads if path.endswith('.service')))
        script = next(script for script in remote.scripts if 'systemctl enable --now' in script)
        probe = script.split("<<'PY'\n")[1].rsplit('\nPY', 1)[0]
        compile(probe, '<panel-check>', 'exec')
        self.assertIn('/api/manager/status', probe)
        self.assertIn("user.get('manageable')", probe)

    def test_password_only_sent_as_protected_file_and_not_in_commands(self):
        remote=FakeRemote();password='test-only-Password-123'
        self.assertEqual(install_panel(remote,'10.61.17.1/24',password),'http://10.61.17.1:8765')
        self.assertEqual(len(remote.uploads),len(FILES)+2)
        saved=[item for item in remote.uploads if item[0].endswith('/bootstrap-password')]
        self.assertEqual(saved[0][1],password.encode());self.assertEqual(saved[0][2],0o600)
        self.assertNotIn(password,'\n'.join(remote.scripts))
        self.assertIn('ip -4 -o addr show dev awg0',remote.scripts[0])
        self.assertIn('rm -f -- /root/rjjvpn-dashboard/bootstrap-password',remote.scripts[-1])
        for name in FILES:self.assertTrue((pathlib.Path(__file__).parents[1]/'portable-panel'/name).is_file())

    def test_conflict_fails_before_uploading_files_or_password(self):
        remote=FakeRemote(conflict=True)
        with self.assertRaises(RuntimeError):install_panel(remote,'172.16.17.1/24','test-only-Password-123')
        self.assertEqual(remote.uploads,[])

    def test_failed_start_attempts_to_remove_bootstrap_password(self):
        class FailedStart(FakeRemote):
            def shell(self, script, **kwargs):
                self.scripts.append(script)
                if 'systemctl enable --now' in script: raise RuntimeError('start failed')
                return 0,'',''
        remote=FailedStart()
        with self.assertRaises(RuntimeError):install_panel(remote,'172.16.17.1/24','test-only-Password-123')
        self.assertIn('rm -f -- /root/rjjvpn-dashboard/bootstrap-password',remote.scripts[-1])


if __name__=='__main__':unittest.main()
