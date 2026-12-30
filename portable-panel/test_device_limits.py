import base64
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock
import device_limits as limits


class LimitTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = Path(folder.name)/'test.sqlite'
        limits.initialize(self.db)
        self.key = base64.b64encode(bytes(range(32))).decode()
        self.user = dict(key=self.key,manageable=True,paused=False,from_client=900,to_client=20)
        self.switch = Mock()
        self.now = 1735689600
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute('CREATE TABLE peers(public_key TEXT,received INTEGER,sent INTEGER)')
            db.execute('INSERT INTO peers VALUES(?,?,?)',(self.key,900,20))

    def set_rule(self,**form):
        limits.save(self.db,self.user,form,self.now)

    def check(self):
        self.user.pop('limits',None)
        limits.check(self.db,{'users':[self.user]},self.switch,self.now)
        return self.user.get('limits',{})

    def test_usage_and_reset(self):
        self.check()
        self.switch.assert_not_called()
        self.set_rule(cap=100)
        self.user.update(from_client=960,to_client=59)
        self.assertEqual(self.check()['used'],99)
        self.user['to_client']+=1
        self.assertEqual(self.check()['reason'],'traffic')
        self.check()
        self.switch.assert_called_once_with(self.key,'pause')
        self.set_rule(cap=110)
        self.assertEqual(self.check()['used'],100)
        self.switch.assert_called_with(self.key,'resume')
        self.set_rule(cap=110,reset='1')
        self.assertEqual(self.check()['used'],0)

    def test_monthly_reset_and_restart(self):
        self.set_rule(cap=10,monthly='1')
        self.user['to_client']+=10
        self.check()
        limits.initialize(self.db)
        self.now+=31*86400
        self.assertEqual(self.check()['used'],0)
        self.switch.assert_called_with(self.key,'resume')

    def test_expiry_takes_priority(self):
        self.set_rule(cap=1,monthly='1',expiry=self.now+10)
        self.now+=10
        self.assertEqual(self.check()['reason'],'expired')
        self.now+=31*86400
        self.check()
        self.switch.assert_called_once_with(self.key,'pause')
        self.set_rule()
        self.check()
        self.switch.assert_called_with(self.key,'resume')

    def test_manual_pause_is_preserved(self):
        self.user['paused']=True
        self.set_rule(expiry=self.now+1)
        self.now+=10
        self.check()
        self.set_rule()
        self.check()
        self.switch.assert_not_called()

    def test_retry_and_invalid_input(self):
        for form in (dict(cap=-1),dict(expiry=self.now-10),dict(cap=10**22)):
            with self.assertRaises(ValueError):
                self.set_rule(**form)
        self.set_rule(cap=1)
        self.user['to_client']+=2
        self.switch.side_effect=RuntimeError()
        self.assertTrue(self.check()['failed'])
        self.assertFalse(self.user['paused'])
        self.switch.side_effect=None
        self.check()
        self.assertTrue(self.user['paused'])

    def test_api_guards_and_save(self):
        import io
        import threading
        from urllib.parse import urlencode
        panel = Mock(DB=self.db,mutation_lock=threading.RLock())
        panel.legacy.CSRF='test-token'
        self.user['ip']='10.0.0.2/32'
        panel.cached_status.return_value={'users':[self.user]}
        api=limits.handler(object,panel)()
        api.path='/api/users/limits'
        api.guard=api.valid_origin=lambda: True
        api.send_page=lambda body,status,*args: status
        def request(address,token):
            raw=urlencode(dict(key=self.key,cap=80,csrf=token)).encode()
            api.rfile=io.BytesIO(raw)
            api.headers={'Content-Type':'application/x-www-form-urlencoded','Content-Length':len(raw)}
            api.client_address=(address,1234)
            return api.do_POST()
        self.assertEqual(request('10.0.0.3','bad'),403)
        self.assertEqual(request('10.0.0.2','test-token'),403)
        panel.update_status.assert_not_called()
        self.assertEqual(request('10.0.0.3','test-token'),200)
        self.assertEqual(self.check()['cap'],80)
        self.user['from_client']+=100
        self.user['limits']=self.check()
        api.path='/api/users/resume'
        self.assertEqual(request('10.0.0.3','test-token'),409)
