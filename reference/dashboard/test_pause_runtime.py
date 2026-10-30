import pathlib,tempfile,unittest
from unittest.mock import patch
from pause_runtime import find_profile
from test_pause_plan import K1,K2
class ProfilesTest(unittest.TestCase):
 def test_profile_identified_and_address_checked(self):
  with tempfile.TemporaryDirectory() as d:
   root=pathlib.Path(d);(root/'client.conf').write_text('[Interface]\nPrivateKey = fake\nAddress = 10.99.0.2/32\n')
   with patch('pause_runtime._read_file',side_effect=lambda p:p.read_bytes()):
    path,address=find_profile(K1,[root],lambda p:K1);self.assertEqual(path.name,'client.conf');self.assertEqual(address,'10.99.0.2/32')
 def test_duplicate_and_missing_profiles_are_refused(self):
  with tempfile.TemporaryDirectory() as d:
   root=pathlib.Path(d)
   for name in ['a.conf','b.conf']:(root/name).write_text('[Interface]\nAddress = 10.99.0.2/32\n')
   with patch('pause_runtime._read_file',side_effect=lambda p:p.read_bytes()):
    with self.assertRaises(ValueError):find_profile(K1,[root],lambda p:K1)
    with self.assertRaises(ValueError):find_profile(K1,[root],lambda p:K2)
if __name__=='__main__':unittest.main()
