import http.client,threading,unittest
from http.server import ThreadingHTTPServer
from urllib.parse import urlencode
from unittest.mock import patch
import dashboard,manager_bridge
from test_pause_plan import K1
class Proxy:
 def change(self,key,action): return key==K1 and action in ('pause','resume')
class HttpTests(unittest.TestCase):
 def test_unauthenticated_switch_is_rejected(self):
  server=ThreadingHTTPServer(('127.0.0.1',0),manager_bridge.ManagerHandler)
  thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
  try:
   with patch.object(dashboard.legacy,'PORT',server.server_port),patch.object(manager_bridge,'PauseProxy',return_value=Proxy()):
    conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5)
    conn.request('POST','/api/users/switch',urlencode({'key':K1,'action':'pause','csrf':dashboard.legacy.CSRF}),{'Content-Type':'application/x-www-form-urlencoded','Origin':f'http://127.0.0.1:{server.server_port}'})
    resp=conn.getresponse();resp.read();self.assertEqual(resp.status,303);conn.close()
  finally:server.shutdown();server.server_close();thread.join()
 def test_switch_rejects_csrf_and_checks_origin(self):
  server=ThreadingHTTPServer(('127.0.0.1',0),manager_bridge.ManagerHandler)
  thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
  try:
   with patch.object(manager_bridge.ManagerHandler,'guard',return_value=True),patch.object(manager_bridge.ManagerHandler,'valid_origin',return_value=True),patch.object(manager_bridge,'PauseProxy',return_value=Proxy()):
    conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5);headers={'Content-Type':'application/x-www-form-urlencoded'}
    for csrf,status in [('bad',403),(dashboard.legacy.CSRF,200)]:
     conn.request('POST','/api/users/switch',urlencode({'key':K1,'action':'pause','csrf':csrf}),headers);resp=conn.getresponse();resp.read();self.assertEqual(resp.status,status)
    conn.close()
  finally:server.shutdown();server.server_close();thread.join()
if __name__=='__main__':unittest.main()
