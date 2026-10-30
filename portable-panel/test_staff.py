import base64
import http.client
import json
import pathlib
import re
import tempfile
import threading
import unittest
from contextlib import closing
from http.server import ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import urlencode

import dashboard
from manager_bridge import ManagerHandler
from staff_store import StaffStore

KEY = base64.b64encode(bytes(range(32))).decode('ascii')
KEY2 = base64.b64encode(bytes(range(1, 33))).decode('ascii')


class StaffTest(unittest.TestCase):
    def test_cyrillic_multiple_devices_and_safe_deletion(self):
        with tempfile.TemporaryDirectory() as folder:
            store = StaffStore(pathlib.Path(folder) / 'db.sqlite')
            store.initialize()
            person = store.create('  Иван Петров  ')
            store.assign(KEY, person['id'])
            store.assign(KEY2, person['id'])
            self.assertEqual(store.list()['devices'], {KEY: person['id'], KEY2: person['id']})
            store.rename(person['id'], 'Иван Иванов')
            self.assertEqual(store.list()['staff'][0]['name'], 'Иван Иванов')
            with self.assertRaises(ValueError): store.delete(person['id'])
            store.assign(KEY, '')
            with self.assertRaises(ValueError): store.delete(person['id'])
            store.assign(KEY2, '')
            store.delete(person['id'])
            self.assertEqual(store.list(), {'staff': [], 'devices': {}})

    def test_validation_and_repeatable_initialization(self):
        with tempfile.TemporaryDirectory() as folder:
            store = StaffStore(pathlib.Path(folder) / 'db.sqlite')
            store.initialize(); person = store.create('Елена'); store.initialize()
            with self.assertRaises(ValueError): store.create('  ')
            with self.assertRaises(ValueError): store.create('имя\nдругая строка')
            with self.assertRaises(ValueError): store.assign('bad-key', person['id'])
            with self.assertRaises(ValueError): store.assign(KEY, 'missing')
            self.assertEqual(store.list()['staff'][0]['name'], 'Елена')

    def test_http_auth_csrf_and_live_peer_validation(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(dashboard, 'DB', pathlib.Path(folder) / 'db.sqlite'), patch.object(dashboard.legacy, 'secret', return_value='test-only-password'), patch.object(dashboard, 'read_peers', return_value={KEY: {}}):
            dashboard.initialize_auth(); StaffStore(dashboard.DB).initialize()
            server = ThreadingHTTPServer(('127.0.0.1', 0), ManagerHandler)
            dashboard.legacy.PORT = server.server_port
            thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
            conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
            origin = f'http://127.0.0.1:{server.server_port}'
            headers = {'Origin': origin, 'Content-Type': 'application/x-www-form-urlencoded'}
            try:
                conn.request('GET', '/api/staff'); response = conn.getresponse(); response.read(); self.assertEqual(response.status, 303)
                conn.request('GET', '/login'); response = conn.getresponse(); page = response.read().decode(); csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
                conn.request('POST', '/login', urlencode({'username': 'admin', 'password': 'test-only-password', 'csrf': csrf}), headers); response = conn.getresponse(); response.read(); self.assertEqual(response.status, 303)
                cookie = response.getheader('Set-Cookie').split(';', 1)[0]; auth = dict(headers, Cookie=cookie)
                conn.request('POST', '/api/staff/create', urlencode({'name': 'Иван', 'csrf': 'bad'}), auth); response = conn.getresponse(); response.read(); self.assertEqual(response.status, 403)
                conn.request('POST', '/api/staff/create', urlencode({'name': 'Иван', 'csrf': csrf}), auth); response = conn.getresponse(); person = json.loads(response.read()); self.assertEqual(response.status, 200)
                conn.request('POST', '/api/staff/assign', urlencode({'id': person['id'], 'key': KEY2, 'csrf': csrf}), auth); response = conn.getresponse(); response.read(); self.assertEqual(response.status, 404)
                conn.request('POST', '/api/staff/assign', urlencode({'id': person['id'], 'key': KEY, 'csrf': csrf}), auth); response = conn.getresponse(); response.read(); self.assertEqual(response.status, 200)
                conn.request('GET', '/api/staff', headers={'Cookie': cookie}); response = conn.getresponse(); result = json.loads(response.read()); self.assertEqual(result['devices'][KEY], person['id'])
                conn.request('POST', '/api/staff/delete', urlencode({'id': person['id'], 'csrf': csrf}), auth); response = conn.getresponse(); response.read(); self.assertEqual(response.status, 400)
            finally:
                conn.close(); server.shutdown(); server.server_close(); thread.join()


if __name__ == '__main__': unittest.main()
