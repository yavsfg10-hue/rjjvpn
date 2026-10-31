import http.client,pathlib,tempfile,threading,unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import quote
import dashboard
from manager_bridge import ManagerHandler

class ConfigFilenameTests(unittest.TestCase):
 def test_sanitizes_control_path_and_reserved_names(self):
  for name in ['../bad\\r\\nX-Evil: yes', 'CON', '  ', 'test/name']:
   header=dashboard.config_download_header(name)
   self.assertNotIn('\\r',header);self.assertNotIn('\\n',header);self.assertNotIn('/',header);self.assertIn('.conf',header)
  self.assertIn('_CON.conf',dashboard.config_download_header('CON'))
 def test_unicode_and_regular_name(self):
  self.assertIn("filename*=UTF-8''"+quote('Иван.conf'),dashboard.config_download_header('Иван'))
  self.assertIn('filename="client-1.conf"',dashboard.config_download_header('client-1'))
 def test_download_uses_server_client_name_and_preserves_contents(self):
  with tempfile.TemporaryDirectory() as d:
   file=pathlib.Path(d)/'test.conf';file.write_bytes(b'[Interface]\\n# test config\\n')
   server=ThreadingHTTPServer(('127.0.0.1',0),ManagerHandler)
   thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
   try:
    with patch.object(ManagerHandler,'guard',return_value=True),patch.object(dashboard,'client_configs',return_value={'public':('alex-phone',str(file))}),patch.object(dashboard,'read_peers',return_value={'public':{}}):
     conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=5);conn.request('GET','/api/config?key=public');response=conn.getresponse();data=response.read()
     self.assertEqual(response.status,200);self.assertEqual(data,file.read_bytes());self.assertIn('filename="alex-phone.conf"',response.getheader('Content-Disposition'));conn.close()
   finally:server.shutdown();server.server_close();thread.join()
if __name__=='__main__':unittest.main()
