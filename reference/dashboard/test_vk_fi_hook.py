import json,subprocess,unittest
from unittest.mock import patch
import fi_metrics
class Hooks(unittest.TestCase):
 def test_each_real_metric_sample_reports_success_or_failure(self):
  data=dict(cpu_total=1000,cpu_idle=500,memory_total=1000,memory_used=100,swap_total=0,swap_used=0,disk_total=1000,disk_used=100)
  success=subprocess.CompletedProcess([],0,json.dumps(data).encode(),b'')
  with patch.object(fi_metrics.subprocess,'run',side_effect=[success,subprocess.TimeoutExpired('ssh',7)]),patch.object(fi_metrics.vk_notifications.SERVICE,'observe_fi') as observe:
   fi_metrics.sample();fi_metrics.sample();self.assertEqual([x.args for x in observe.call_args_list],[(True,),(False,)])
 def test_notification_error_cannot_stop_metrics(self):
  with patch.object(fi_metrics,'read_remote',side_effect=OSError()),patch.object(fi_metrics.vk_notifications.SERVICE,'observe_fi',side_effect=RuntimeError()):fi_metrics.sample()
if __name__=='__main__':unittest.main()
