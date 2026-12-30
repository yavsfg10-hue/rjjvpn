import http.client
import pathlib
import subprocess
import tempfile
import threading
import unittest
from urllib.parse import urlencode
from http.server import ThreadingHTTPServer
from unittest.mock import patch

import dashboard
from manager_bridge import ManagerHandler


class PortablePanelTest(unittest.TestCase):
    def test_logo_available_on_login_page(self):
        server=ThreadingHTTPServer(('127.0.0.1',0),ManagerHandler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with patch.object(dashboard.legacy,'PORT',server.server_port):
                conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
                conn.request('GET','/logo.png'); response=conn.getresponse(); data=response.read()
                self.assertEqual(response.status,200); self.assertEqual(response.getheader('Content-Type'),'image/png'); self.assertTrue(data.startswith(b'\x89PNG\r\n\x1a\n'))
                conn.request('GET','/login'); response=conn.getresponse(); self.assertIn(b'/logo.png',response.read())
                conn.close()
        finally:server.shutdown();server.server_close();thread.join()

    def test_only_private_or_loopback_addresses_are_allowed(self):
        for address in ('10.61.17.1','172.16.17.1','192.168.42.1'):
            self.assertEqual(dashboard.validate_bind(address,address),address)
            self.assertEqual(dashboard.validate_bind('127.0.0.1',address),'127.0.0.1')
        for bind, address in [('0.0.0.0','10.61.17.1'),('1.1.1.1','1.1.1.1'),('127.0.0.1','8.8.8.8'),('192.168.2.1','10.0.0.1')]:
            with self.subTest(bind=bind,address=address), self.assertRaises(ValueError):dashboard.validate_bind(bind,address)

    def test_profiles_discovered_in_configured_directory_and_ambiguity_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder)
            (root/'phone.conf').write_text('[Interface]\nPrivateKey = secret-a\n',encoding='utf-8')
            (root/'tablet.conf').write_text('[Interface]\nPrivateKey = secret-b\n',encoding='utf-8')
            def pubkey(args, **kwargs):
                value=kwargs['input'].strip()
                return subprocess.CompletedProcess(args,0,stdout={'secret-a':'public-a','secret-b':'public-b'}[value]+'\n')
            with patch.object(dashboard,'CLIENT_DIR',root),patch.object(dashboard.subprocess,'run',side_effect=pubkey):
                result=dashboard.client_configs()
                self.assertEqual({k:v[0] for k,v in result.items()},{'public-a':'phone','public-b':'tablet'})
                (root/'copy.conf').write_text('[Interface]\nPrivateKey = secret-a\n',encoding='utf-8')
                self.assertNotIn('public-a',dashboard.client_configs())

    def test_login_accepts_selected_vpn_host_and_rejects_other_host(self):
        server=ThreadingHTTPServer(('127.0.0.1',0),ManagerHandler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with patch.object(dashboard,'VPN_IP','172.22.41.1'),patch.object(dashboard.legacy,'PORT',server.server_port):
                connection=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
                try:
                    connection.request('GET','/login',headers={'Host':f'172.22.41.1:{server.server_port}'})
                    response=connection.getresponse();response.read();self.assertEqual(response.status,200)
                    connection.request('GET','/login',headers={'Host':f'8.8.8.8:{server.server_port}'})
                    response=connection.getresponse();response.read();self.assertEqual(response.status,403)
                finally:connection.close()
        finally:server.shutdown();server.server_close();thread.join()

    def test_disabled_management_rejects_requests_without_invoking_cli(self):
        server=ThreadingHTTPServer(('127.0.0.1',0),ManagerHandler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with patch.object(dashboard.legacy,'PORT',server.server_port),patch.object(ManagerHandler,'guard',return_value=True),patch.object(dashboard.subprocess,'run') as command:
                connection=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
                try:
                    for path in ('/api/users/create','/api/users/delete','/api/users/pause','/api/users/resume'):
                        connection.request('POST',path,'');response=connection.getresponse();response.read();self.assertEqual(response.status,405)
                    connection.request('GET','/api/manager/status');response=connection.getresponse();data=response.read()
                    self.assertEqual(response.status,200);self.assertIn(b'"enabled": false',data);self.assertIn(b'"can_delete": false',data)
                    command.assert_not_called()
                finally:connection.close()
        finally:server.shutdown();server.server_close();thread.join()

    def test_enabled_create_requires_csrf_and_returns_confirmed_result(self):
        from unittest.mock import Mock
        server=ThreadingHTTPServer(('127.0.0.1',0),ManagerHandler)
        server.create_manager=Mock()
        server.create_manager.create.return_value={'id':'phone','address':'172.16.17.4'}
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with patch.object(ManagerHandler,'guard',return_value=True),patch.object(ManagerHandler,'valid_origin',return_value=True):
                connection=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
                try:
                    headers={'Content-Type':'application/x-www-form-urlencoded'}
                    connection.request('POST','/api/users/create',urlencode({'name':'phone','csrf':'bad'}),headers)
                    response=connection.getresponse();response.read();self.assertEqual(response.status,403)
                    server.create_manager.create.assert_not_called()
                    connection.request('POST','/api/users/create',urlencode({'name':'phone','csrf':dashboard.legacy.CSRF}),headers)
                    response=connection.getresponse();data=response.read();self.assertEqual(response.status,201)
                    self.assertIn(b'172.16.17.4',data);server.create_manager.create.assert_called_once_with('phone')
                    for op in ('pause', 'resume', 'delete'):
                        endpoint = '/api/users/' + op
                        server.create_manager.change.reset_mock()
                        connection.request('POST', endpoint, urlencode({'key':'test','csrf':'bad'}), headers)
                        response=connection.getresponse();response.read();self.assertEqual(response.status,403)
                        server.create_manager.change.assert_not_called()
                        with patch('manager_bridge.StaffStore') as staff:
                            connection.request('POST', endpoint, urlencode({'key':'test','csrf':dashboard.legacy.CSRF}), headers)
                            response=connection.getresponse();response.read();self.assertEqual(response.status,200)
                            server.create_manager.change.assert_called_once_with(op, 'test', '127.0.0.1')
                            if op == 'delete':
                                staff.return_value.assign.assert_called_once_with('test','')
                finally:connection.close()
        finally:server.shutdown();server.server_close();thread.join()


if __name__=='__main__':unittest.main()
