import pathlib,tempfile,unittest
from pause_store import SwitchStore
class StoreTests(unittest.TestCase):
 def test_persists_and_commits_atomically(self):
  with tempfile.TemporaryDirectory() as d:
   path=pathlib.Path(d)/'state.sqlite3';s=SwitchStore(path)
   snap={'public_key':'key','address':'10.0.0.2/32','peer_block':'safe'};entry={'action':'pause','public_key':'key','snapshot':snap}
   s.begin(entry);self.assertEqual(SwitchStore(path).pending(),entry);s.commit(entry)
   self.assertIsNone(s.pending());self.assertEqual(SwitchStore(path).get('key'),snap)
   resume={'action':'resume','public_key':'key','snapshot':snap};s.begin(resume);s.commit(resume)
   self.assertIsNone(SwitchStore(path).get('key'))
 def test_conflicting_commit_cannot_clear_pending(self):
  with tempfile.TemporaryDirectory() as d:
   s=SwitchStore(pathlib.Path(d)/'db');entry={'action':'pause','public_key':'a','snapshot':{}};s.begin(entry)
   with self.assertRaises(ValueError):s.commit(dict(entry,public_key='b'))
   self.assertEqual(s.pending(),entry);self.assertIsNone(s.get('a'))
if __name__=='__main__':unittest.main()
