import pathlib,sqlite3,tempfile,unittest
from contextlib import closing
from unittest.mock import patch
import dashboard
from test_pause_plan import K1,K2

class SnapshotTests(unittest.TestCase):
 def test_paused_clients_remain_visible_and_keep_traffic(self):
  with tempfile.TemporaryDirectory() as d:
   db=pathlib.Path(d)/'db'
   def peers(interface):
    if interface=='awg1':return {}
    return {K2:{'transfer':['20','30'],'allowed-ips':['10.99.0.3/32'],'latest-handshakes':['0']}}
   with patch.object(dashboard,'DB',db),patch.object(dashboard,'read_peers',side_effect=peers),patch.object(dashboard,'client_names',return_value={K1:'paused',K2:'active'}),patch.object(dashboard.PauseProxy,'list_paused',return_value=[{'key':K1,'address':'10.99.0.2/32'}]),patch.object(dashboard.fi_metrics,'current',return_value=None):
    dashboard.snapshot()
    with closing(sqlite3.connect(db)) as conn,conn:conn.execute('INSERT INTO peers VALUES (?,?,?,?,?,?)',(K1,1,2,100,200,1))
    data=dashboard.snapshot();paused=next(u for u in data['users'] if u['key']==K1)
    self.assertTrue(paused['paused']);self.assertFalse(paused['active']);self.assertEqual((paused['from_client'],paused['to_client']),(100,200));self.assertTrue(paused['config_available']);self.assertEqual(data['pause_state'],'ok')
 def test_unreadable_pause_state_does_not_break_dashboard(self):
  with tempfile.TemporaryDirectory() as d,patch.object(dashboard,'DB',pathlib.Path(d)/'db'),patch.object(dashboard,'read_peers',return_value={}),patch.object(dashboard,'client_names',return_value={}),patch.object(dashboard.PauseProxy,'list_paused',side_effect=ValueError()),patch.object(dashboard.fi_metrics,'current',return_value=None):
   self.assertEqual(dashboard.snapshot()['pause_state'],'unknown')
if __name__=='__main__':unittest.main()
