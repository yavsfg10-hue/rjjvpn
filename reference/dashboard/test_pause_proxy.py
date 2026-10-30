import pathlib,subprocess,tempfile,unittest
from unittest.mock import patch
from pause_store import SwitchStore
from pause_proxy import PauseProxy
from test_pause_plan import K1

class ProxyTests(unittest.TestCase):
 def test_paused_state_does_not_expose_peer_block(self):
  with tempfile.TemporaryDirectory() as d:
   path=pathlib.Path(d)/'state.sqlite3'; store=SwitchStore(path)
   snap={'public_key':K1,'address':'10.99.0.2/32','peer_block':'sensitive details'};entry={'action':'pause','public_key':K1,'snapshot':snap}
   store.begin(entry)
   with patch('pause_proxy._read_file',side_effect=lambda p,n:p.read_bytes()):
    with self.assertRaises(ValueError):PauseProxy(path).list_paused()
    store.commit(entry)
    self.assertEqual(PauseProxy(path).list_paused(),[{'key':K1,'address':'10.99.0.2/32'}])
 def test_cli_refuses_invalid_actions_and_confirms_result(self):
  proxy=PauseProxy()
  with self.assertRaises(ValueError):proxy.change(K1,'erase')
  with patch('pause_proxy.subprocess.run',return_value=subprocess.CompletedProcess([],0,b'SWITCH_OK\n',b'')) as call:
   self.assertTrue(proxy.change(K1,'pause'));self.assertEqual(call.call_args.args[0][-2:],['--pause',K1])
  with patch('pause_proxy.subprocess.run',return_value=subprocess.CompletedProcess([],1,b'',b'')):self.assertFalse(proxy.change(K1,'resume'))
if __name__=='__main__':unittest.main()
