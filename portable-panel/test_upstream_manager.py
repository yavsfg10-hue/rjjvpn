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


if __name__=='__main__':unittest.main()
