import json
import subprocess
import time
import unittest
from unittest.mock import patch
import fi_metrics as m

BASE = {'cpu_total':1000,'cpu_idle':500,'memory_total':1000,'memory_used':250,'swap_total':0,'swap_used':0,'disk_total':2000,'disk_used':500}
class TestMetrics(unittest.TestCase):
    def setUp(self):
        m.LATEST = m.PREVIOUS = None
    def result(self, raw):
        return subprocess.CompletedProcess([], 0, json.dumps(raw).encode(), b'')
    def test_valid_and_cpu_delta(self):
        later = dict(BASE, cpu_total=1100, cpu_idle=560)
        with patch.object(m.subprocess,'run',side_effect=[self.result(BASE),self.result(later)]):
            m.sample(); self.assertIsNone(m.current()['metrics']['cpu_pct'])
            m.sample(); self.assertEqual(m.current()['metrics']['cpu_pct'],40.0)
            self.assertEqual(m.current()['details']['swap_total'],0)
    def test_failure_does_not_return_stale_data(self):
        with patch.object(m.subprocess,'run',side_effect=[self.result(BASE),subprocess.TimeoutExpired('ssh',7)]):
            m.sample(); self.assertIsNotNone(m.current()); m.sample(); self.assertIsNone(m.current())
    def test_bad_values_rejected(self):
        with patch.object(m.subprocess,'run',return_value=self.result(dict(BASE,memory_used=2000))):
            m.sample(); self.assertIsNone(m.current())
    def test_expired_data(self):
        m.LATEST={'sampled_at':int(time.time())-100}
        self.assertIsNone(m.current())
if __name__ == '__main__': unittest.main()
