import unittest
from cascade import verify
from remote import RemoteError

class Remote:
    def __init__(self, output): self.output=output
    def shell(self, *args, **kwargs): return 0,self.output,''

OK='''active
active
active
1.1.1.1 dev awg1 table 100
Number of entries: 8664
10001: from all fwmark 0x1 unreachable
'''
class VerifyTest(unittest.TestCase):
    def test_good(self): self.assertEqual(verify(Remote(OK),'10.0.0.1/24','8.8.8.8'),OK)
    def test_missing_fail_closed_rule_fails(self):
        with self.assertRaises(RemoteError): verify(Remote(OK.replace('10001:', '10002:')),'10.0.0.1/24','8.8.8.8')
    def test_nearly_empty_set_fails(self):
        with self.assertRaises(RemoteError): verify(Remote(OK.replace('8664','1')),'10.0.0.1/24','8.8.8.8')
    def test_wrong_route_fails(self):
        with self.assertRaises(RemoteError): verify(Remote(OK.replace('dev awg1 table 100','dev ens3')),'10.0.0.1/24','8.8.8.8')
if __name__=='__main__': unittest.main()
