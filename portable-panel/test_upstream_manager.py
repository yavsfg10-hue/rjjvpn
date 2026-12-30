import base64
import contextlib
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from upstream_manager import CreateError, UpstreamManager, profile_identity


class UpstreamManagerTest(unittest.TestCase):
    def test_profile_addresses_are_validated(self):
        import ipaddress
        subnet=ipaddress.IPv4Network('172.16.17.0/24')
        self.assertEqual(profile_identity('[Interface]\nPrivateKey = test-key\nAddress = 172.16.17.4/32\n',subnet),('test-key','172.16.17.4'))
        for address in ('8.8.8.8/32','172.16.17.4/24','172.16.17.255/32'):
            with self.subTest(address=address),self.assertRaises(ValueError):
                profile_identity('[Interface]\nPrivateKey = test-key\nAddress = '+address+'\n',subnet)

    def test_create_requires_upstream_success_and_live_peer_match(self):
        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder);profile=root/'phone.conf';calls=[]
            def run(args, **kwargs):
                calls.append((args,kwargs))
                if args[0]=='bash':
                    profile.write_text('[Interface]\nPrivateKey = PRIVATE-TEST-ONLY\nAddress = 172.16.17.4/32\n',encoding='utf-8');profile.chmod(0o600)
                    return subprocess.CompletedProcess(args,0,stdout=json.dumps({'ok':True,'applied':True,'added':1}))
                if args[1]=='pubkey':return subprocess.CompletedProcess(args,0,stdout='PUBLIC-TEST\n')
                return subprocess.CompletedProcess(args,0,stdout='PUBLIC-TEST\t172.16.17.4/32\n')
            manager=UpstreamManager(root,'172.16.17.0/24','172.16.17.1')
            with patch.dict(os.environ,{'AWG_SKIP_APPLY':'1','AWG_APPLY_MODE':'restart'}),patch('upstream_manager.subprocess.run',side_effect=run):
                result=manager.create('phone')
            self.assertEqual(result,{'id':'phone','address':'172.16.17.4'})
            self.assertNotIn('PRIVATE-TEST-ONLY',str(result))
            self.assertIn('--allowed-ips=0.0.0.0/0,::/0', calls[0][0])
            self.assertIn('--apply-mode=syncconf',calls[0][0])
            self.assertNotIn('AWG_SKIP_APPLY',calls[0][1]['env'])
            self.assertNotIn('AWG_APPLY_MODE',calls[0][1]['env'])

    def test_unconfirmed_result_never_reports_success(self):
        with tempfile.TemporaryDirectory() as folder:
            manager=UpstreamManager(folder,'172.16.17.0/24','172.16.17.1')
            result=subprocess.CompletedProcess([],0,stdout=json.dumps({'ok':True,'applied':False,'added':1}))
            with patch('upstream_manager.subprocess.run',return_value=result) as run:
                with self.assertRaises(CreateError):manager.create('phone')
                self.assertEqual(run.call_count,1)

    def test_live_mismatch_and_existing_file_fail_safely(self):
        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder);profile=root/'phone.conf'
            manager=UpstreamManager(root,'172.16.17.0/24','172.16.17.1')
            def run(args,**kwargs):
                if args[0]=='bash':
                    profile.write_text('[Interface]\nPrivateKey = test\nAddress = 172.16.17.4/32\n');profile.chmod(0o600)
                    return subprocess.CompletedProcess(args,0,stdout='{"ok":true,"applied":true,"added":1}')
                if args[1]=='pubkey':return subprocess.CompletedProcess(args,0,stdout='public\n')
                return subprocess.CompletedProcess(args,0,stdout='public\t172.16.17.5/32\n')
            with patch('upstream_manager.subprocess.run',side_effect=run):
                with self.assertRaises(CreateError):manager.create('phone')
            with patch('upstream_manager.subprocess.run') as command:
                with self.assertRaises(CreateError):manager.create('phone')
                command.assert_not_called()



class LifecycleTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = pathlib.Path(folder.name)
        manager = self.manager = UpstreamManager(root, '10.7.0.0/24', '10.7.0.1')
        manager.config = root / 'awg0.conf'
        self.key, self.placeholder, other = (base64.b64encode(bytes([n])*32).decode() for n in (1,2,3))
        self.original = ('[Interface]\nPrivateKey = dummy\n\n[Peer]\n#_Name = phone\nPublicKey = '
                         +self.key+'\nPresharedKey = dummy\nAllowedIPs = 10.7.0.2/32\n\n'
                         '[Peer]\n#_Name = work\nPublicKey = '+other+'\nAllowedIPs = 10.7.0.3/32\n')
        manager.config.write_bytes(self.original.encode())
        self.profile = root / 'phone.conf'
        self.profile.write_text('[Interface]\nPrivateKey = phone\nAddress = 10.7.0.2/32\n')
        for path in (manager.config, self.profile):
            path.chmod(0o600)
        self.live = self.original
        self.fail = False
        if os.name == 'nt':
            manager._locked = contextlib.nullcontext
        mock = patch('upstream_manager.run', side_effect=self.awg)
        mock.start()
        self.addCleanup(mock.stop)

    def awg(self, *args, data=None):
        import re
        if args[1] == 'genkey': return 'temporary\n'
        if args[1] == 'pubkey': return self.key if data == 'phone\n' else self.placeholder
        if args[1] == 'strip': return self.manager.config.read_text()
        if args[1] == 'syncconf':
            self.live = data
            if self.fail:
                self.fail = False
                raise subprocess.TimeoutExpired('syncconf', 12)
            return ''
        self.assertEqual(args, ('awg','show','awg0','allowed-ips'))
        return ''.join(k+'\t'+ip+'\n' for k,ip in re.findall(
            r'PublicKey = (\S+)\n(?:PresharedKey = \S+\n)?AllowedIPs = (\S+)',self.live))

    def test_pause_resume_preserves_profile_other_peer_and_address(self):
        before = self.profile.read_bytes()
        self.manager.change('pause', self.key, '10.7.0.3')
        self.assertNotIn(self.key,self.manager._live())
        self.assertEqual(self.manager.clients(self.manager._live())[self.key][1],self.placeholder)
        self.manager.change('resume', self.key, '10.7.0.3')
        self.assertEqual(self.live, self.original)
        self.assertEqual(self.profile.read_bytes(), before)

    def test_rollback_after_partial_apply(self):
        self.fail = True
        with self.assertRaises(subprocess.TimeoutExpired):
            self.manager.change('pause', self.key, '10.7.0.3')
        self.assertEqual(self.live, self.original)
        self.assertEqual(self.manager.config.read_text(), self.original)

    def test_protect_own_profile_and_inconsistent_live_state(self):
        with patch.object(self.manager, '_cli') as cli:
            for op in ('pause','delete'):
                with self.assertRaises(ValueError):
                    self.manager.change(op, self.key, '10.7.0.2')
            self.live = self.live.replace('.2/32','.9/32')
            with self.assertRaises(ValueError):
                self.manager.change('delete', self.key, '10.7.0.3')
            cli.assert_not_called()

    def test_delete_requires_confirmed_removal_even_when_paused(self):
        self.manager.change('pause', self.key, '10.7.0.3')
        with patch.object(self.manager, '_cli'):
            with self.assertRaises(CreateError):
                self.manager.change('delete', self.key, '10.7.0.3')
        def remove(*args):
            self.live = '[Interface]\n[Peer]'+self.live.split('[Peer]')[-1]
            self.manager.config.write_text(self.live)
            self.profile.unlink()
        with patch.object(self.manager, '_cli', side_effect=remove) as cli:
            self.manager.change('delete', self.key, '10.7.0.3')
            cli.assert_called_once_with('remove','phone','--yes')
        self.assertEqual(len(self.manager._live()),1)


if __name__=='__main__':unittest.main()
