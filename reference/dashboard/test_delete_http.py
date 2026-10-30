"""Delete endpoint security and result handling with a fake manager only."""
import base64
import http.client
import json
import pathlib
import re
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import urlencode

import dashboard
from manager_bridge import ManagerHandler
from staff_store import StaffStore

KEY = base64.b64encode(bytes(range(32))).decode('ascii')
OTHER = base64.b64encode(bytes(range(1, 33))).decode('ascii')


class FakeDeleter:
    def __init__(self): self.allow = True; self.result = True; self.calls = []
    def can_delete(self, key): return self.allow and key == KEY
    def delete(self, key): self.calls.append(key); return self.result


class DeleteHttpTest(unittest.TestCase):
    def test_auth_csrf_eligibility_failure_and_confirmed_success(self):
        peers = {KEY: {'allowed-ips': ['10.99.0.4/32'], 'latest-handshakes': ['0'], 'transfer': ['0', '0']}}
        with tempfile.TemporaryDirectory() as folder, patch.object(dashboard, 'DB', pathlib.Path(folder)/'db.sqlite'), patch.object(dashboard.legacy, 'secret', return_value='test-only-password'), patch.object(dashboard, 'client_names', return_value={}), patch.object(dashboard, 'read_peers', side_effect=lambda name: peers if name == 'awg0' else {}):
            dashboard.initialize_auth(); store = StaffStore(dashboard.DB); store.initialize()
            person = store.create('Тест'); store.assign(KEY, person['id'])
            server = ThreadingHTTPServer(('127.0.0.1', 0), ManagerHandler); server.delete_manager = FakeDeleter()
            dashboard.legacy.PORT = server.server_port
            thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
            conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
            headers = {'Origin': f'http://127.0.0.1:{server.server_port}', 'Content-Type': 'application/x-www-form-urlencoded'}
            def post(body, extra):
                conn.request('POST', '/api/users/delete', urlencode(body), extra)
                response = conn.getresponse(); data = response.read(); return response.status, data
            try:
                status, _ = post({'key': KEY, 'csrf': 'bad'}, headers); self.assertEqual(status, 303)
                conn.request('GET', '/login'); response = conn.getresponse(); page = response.read().decode(); csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
                conn.request('POST', '/login', urlencode({'username': 'admin', 'password': 'test-only-password', 'csrf': csrf}), headers); response = conn.getresponse(); response.read(); cookie = response.getheader('Set-Cookie').split(';', 1)[0]
                auth = dict(headers, Cookie=cookie)
                status, _ = post({'key': KEY, 'csrf': 'bad'}, auth); self.assertEqual(status, 403)
                status, _ = post({'key': KEY, 'csrf': csrf}, dict(auth, Origin='http://untrusted.invalid')); self.assertEqual(status, 403)
                status, _ = post({'key': OTHER, 'csrf': csrf}, auth); self.assertEqual(status, 409)
                self.assertEqual(server.delete_manager.calls, [])
                server.delete_manager.result = False
                status, _ = post({'key': KEY, 'csrf': csrf}, auth); self.assertEqual(status, 503)
                self.assertEqual(store.list()['devices'][KEY], person['id'])
                server.delete_manager.result = True
                status, payload = post({'key': KEY, 'csrf': csrf}, auth); self.assertEqual(status, 200)
                self.assertTrue(json.loads(payload)['ok'])
                self.assertNotIn(KEY, store.list()['devices'])
            finally:
                conn.close(); server.shutdown(); server.server_close(); thread.join()


if __name__ == '__main__': unittest.main()
