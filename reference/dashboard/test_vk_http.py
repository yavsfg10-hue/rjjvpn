import http.client,json,pathlib,tempfile,threading,unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import urlencode
import dashboard,manager_bridge,vk_notifications

class HTTPTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.calls=[]
  self.service=vk_notifications.VKNotifications(self.tmp.name,api=lambda method,token,params:(self.calls.append(method) or ({'count':0,'items':[]} if method.endswith('getConversations') else 123)))
  self.server=ThreadingHTTPServer(('127.0.0.1',0),manager_bridge.ManagerHandler)
  self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
  self.p1=patch.object(vk_notifications,'SERVICE',self.service);self.p1.start();self.addCleanup(self.p1.stop)
  self.p2=patch.object(dashboard.legacy,'PORT',self.server.server_port);self.p2.start();self.addCleanup(self.p2.stop)
  self.conn=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=5)
  self.addCleanup(self.shutdown)
 def shutdown(self):self.conn.close();self.server.shutdown();self.server.server_close();self.thread.join()
 def request(self,method,path,form=None,cookie=None,origin=True):
  headers={}
  if form is not None:headers['Content-Type']='application/x-www-form-urlencoded'
  if cookie:headers['Cookie']='rjjvpn='+cookie
  if origin:headers['Origin']=f'http://127.0.0.1:{self.server.server_port}'
  self.conn.request(method,path,urlencode(form) if form is not None else None,headers)
  result=self.conn.getresponse();data=result.read();return result.status,data
 def test_access_csrf_secret_and_test_policy(self):
  code,_=self.request('GET','/api/vk/status');self.assertEqual(code,303)
  token=dashboard.session_create()
  form={'token':'vk1.TEST_SECRET_abc','peer_id':'42','enabled':'0','csrf':'bad'}
  code,_=self.request('POST','/api/vk/settings',form,token);self.assertEqual(code,403)
  form['csrf']=dashboard.legacy.CSRF
  code,_=self.request('POST','/api/vk/settings',form,token,origin=False);self.assertEqual(code,403)
  code,_=self.request('POST','/api/vk/settings',form,token);self.assertEqual(code,200)
  code,body=self.request('GET','/api/vk/status',cookie=token);self.assertEqual(code,200);self.assertNotIn(b'vk1.TEST_SECRET_abc',body)
  data=json.loads(body);self.assertTrue(data['token_configured']);self.assertFalse(data['enabled'])
  code,_=self.request('POST','/api/vk/test',{'csrf':dashboard.legacy.CSRF},token);self.assertEqual(code,400);self.assertEqual(self.calls,[])
  form.update(token='',enabled='1');code,_=self.request('POST','/api/vk/settings',form,token);self.assertEqual(code,200)
  code,_=self.request('POST','/api/vk/test',{'csrf':dashboard.legacy.CSRF},token);self.assertEqual(code,200);self.assertEqual(self.calls,[])
  self.service.process_once();self.assertEqual(self.calls,['messages.send'])
if __name__=='__main__':unittest.main()
