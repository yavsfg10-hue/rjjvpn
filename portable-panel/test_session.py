import http.client
import threading
import time
from http.server import ThreadingHTTPServer
from urllib.parse import urlencode
import unittest
from unittest.mock import patch
import dashboard
from manager_bridge import ManagerHandler

class SessionTest(unittest.TestCase):
    def setUp(self): dashboard.SESSIONS.clear()
    def test_idle_expiry_and_activity(self):
        with patch.object(dashboard.time,'monotonic',return_value=1000) as clock:
            token=dashboard.session_create()
            clock.return_value=2799; self.assertTrue(dashboard.session_valid(token))
            self.assertTrue(dashboard.session_valid(token,touch=True))
            clock.return_value=4598; self.assertTrue(dashboard.session_valid(token))
            clock.return_value=4599; self.assertFalse(dashboard.session_valid(token))
            self.assertFalse(dashboard.session_valid(token,touch=True))
    def test_status_checks_do_not_extend_idle(self):
        with patch.object(dashboard.time,'monotonic',return_value=1000) as clock:
            token=dashboard.session_create()
            clock.return_value=2000; self.assertTrue(dashboard.session_valid(token))
            clock.return_value=2800; self.assertFalse(dashboard.session_valid(token))
    def test_absolute_expiry_and_key_rotation(self):
        with patch.object(dashboard.time,'monotonic',return_value=1000) as clock:
            token=dashboard.session_create()
            for offset in range(1200,28800,1200):
                clock.return_value=1000+offset; self.assertTrue(dashboard.session_valid(token,touch=True))
            clock.return_value=29800; self.assertFalse(dashboard.session_valid(token))
            token=dashboard.session_create()
            with patch.object(dashboard.legacy,'SESSION_KEY',b'new-session-key'):
                self.assertFalse(dashboard.session_valid(token))
    def test_http_activity_requires_csrf_and_polls_do_not_extend(self):
        server=ThreadingHTTPServer(('127.0.0.1',0),ManagerHandler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with patch.object(dashboard.legacy,'PORT',server.server_port):
                token=dashboard.session_create(); cookie='rjjvpn='+token
                headers={'Cookie':cookie,'Origin':f'http://127.0.0.1:{server.server_port}','Content-Type':'application/x-www-form-urlencoded'}
                conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
                before=dashboard.SESSIONS[token][0]
                conn.request('GET','/api/csrf',headers={'Cookie':cookie}); resp=conn.getresponse();resp.read();self.assertEqual(resp.status,200)
                self.assertEqual(dashboard.SESSIONS[token][0],before)
                conn.request('POST','/api/activity',urlencode({'csrf':'bad'}),headers);resp=conn.getresponse();resp.read();self.assertEqual(resp.status,403)
                self.assertEqual(dashboard.SESSIONS[token][0],before)
                conn.request('POST','/api/activity',urlencode({'csrf':dashboard.legacy.CSRF}),headers);resp=conn.getresponse();resp.read();self.assertEqual(resp.status,200)
                self.assertGreaterEqual(dashboard.SESSIONS[token][0],before)
                _,created,key=dashboard.SESSIONS[token]; dashboard.SESSIONS[token]=(time.monotonic()-1800,created,key)
                conn.request('GET','/api/csrf',headers={'Cookie':cookie});resp=conn.getresponse();resp.read();self.assertEqual(resp.status,303);self.assertEqual(resp.getheader('Location'),'/login')
                conn.close()
        finally: server.shutdown();server.server_close();thread.join()

    def test_logout_revokes_only_current_session_and_requires_csrf(self):
        server=ThreadingHTTPServer(('127.0.0.1',0),ManagerHandler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with patch.object(dashboard.legacy,'PORT',server.server_port):
                token=dashboard.session_create(); other=dashboard.session_create()
                headers={'Cookie':'rjjvpn='+token,'Origin':f'http://127.0.0.1:{server.server_port}','Content-Type':'application/x-www-form-urlencoded'}
                conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
                conn.request('POST','/api/logout',urlencode({'csrf':'bad'}),headers);resp=conn.getresponse();resp.read();self.assertEqual(resp.status,403);self.assertTrue(dashboard.session_valid(token))
                conn.request('POST','/api/logout',urlencode({'csrf':dashboard.legacy.CSRF}),headers);resp=conn.getresponse();resp.read();self.assertEqual(resp.status,303);self.assertEqual(resp.getheader('Location'),'/login');self.assertIn('Max-Age=0',resp.getheader('Set-Cookie'))
                self.assertFalse(dashboard.session_valid(token));self.assertTrue(dashboard.session_valid(other));conn.close()
        finally:server.shutdown();server.server_close();thread.join()

    def test_session_tokens_are_distinct(self):
        self.assertNotEqual(dashboard.session_create(),dashboard.session_create())

if __name__=='__main__':unittest.main()
