import io,json,os,pathlib,queue,sqlite3,tempfile,threading,time,unittest,urllib.error
from unittest.mock import patch
from vk_notifications import VKNotifications,VKError,call_vk

class Clock:
 def __init__(self): self.now=1700000000
 def __call__(self): return self.now
class FakeAPI:
 def __init__(self):self.calls=[];self.fail=False
 def __call__(self,method,token,params):
  self.calls.append((method,token,dict(params)))
  if self.fail:raise VKError('VK API: код ошибки 6')
  return {'count':0,'items':[]} if method=='messages.getConversations' else 123
class Tests(unittest.TestCase):
 def setUp(self):self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.clock=Clock();self.api=FakeAPI();self.s=VKNotifications(self.temp.name,self.clock,self.api)
 def configure(self):self.s.save('vk1.TEST_SECRET_abc','12345',True)
 def test_disabled_default_and_token_not_in_status_or_db(self):
  self.assertFalse(self.s.status()['enabled']);self.s.observe_fi(False);self.s.process_once();self.assertEqual(self.api.calls,[])
  with self.assertRaises(ValueError):self.s.enqueue('test')
  self.configure();status=self.s.status();self.assertNotIn('vk1.TEST_SECRET_abc',json.dumps(status))
  self.assertNotIn(b'vk1.TEST_SECRET_abc',pathlib.Path(self.temp.name,'vk-notifications.sqlite3').read_bytes())
  self.assertEqual(self.s.config_path.read_text().count('vk1.TEST_SECRET_abc'),1)
 def test_three_failures_and_recovery_are_deduplicated_and_persist(self):
  self.configure()
  for _ in range(2):self.s.observe_fi(False);self.s.process_once()
  self.assertEqual(len(self.api.calls),0)
  self.s=VKNotifications(self.temp.name,self.clock,self.api);self.s.observe_fi(False);self.s.process_once();self.assertEqual(len(self.api.calls),1)
  for _ in range(4):self.s.observe_fi(False);self.s.process_once()
  self.assertEqual(len(self.api.calls),1)
  self.s=VKNotifications(self.temp.name,self.clock,self.api);self.s.observe_fi(True);self.s.process_once();self.s.observe_fi(True);self.s.process_once()
  self.assertEqual(len(self.api.calls),2);self.assertIn('ВОССТАНОВЛЕНО',self.api.calls[-1][2]['message'])
 def test_transient_storage_error_preserves_observation_order(self):
  self.configure()
  for _ in range(2):self.s.observe_fi(False);self.s.process_once()
  self.s.observe_fi(True)
  with patch.object(self.s,'_record_observation',side_effect=sqlite3.OperationalError('temporary')):
   with self.assertRaises(sqlite3.OperationalError):self.s.process_once()
  self.s.observe_fi(False);self.s.observe_fi(False);self.s.process_once()
  self.assertEqual(self.api.calls,[])
 def test_lost_observations_cannot_cause_false_alarm_or_recovery(self):
  self.configure()
  for _ in range(2):self.s.observe_fi(False);self.s.process_once()
  self.s.observations=queue.Queue(maxsize=2)
  self.s.observe_fi(False);self.s.observe_fi(True);self.s.observe_fi(False);self.s.process_once()
  self.assertEqual(self.api.calls,[])
  for _ in range(3):self.s.observe_fi(False);self.s.process_once()
  self.assertEqual(len(self.api.calls),1)
  self.s.observe_fi(False);self.s.observe_fi(True);self.s.observe_fi(False);self.s.process_once()
  self.assertEqual(len(self.api.calls),1)
 def test_failures_reset_on_success(self):
  self.configure()
  for value in [False,False,True,False,False]:self.s.observe_fi(value);self.s.process_once()
  self.assertEqual(len(self.api.calls),0)
 def test_retry_has_backoff_and_same_random_id(self):
  self.configure();self.api.fail=True;self.s.enqueue('test');self.s.process_once();first=self.api.calls[0][2]['random_id'];self.s.process_once();self.assertEqual(len(self.api.calls),1)
  self.clock.now+=30;self.api.fail=False;self.s.process_once();self.assertEqual(len(self.api.calls),2);self.assertEqual(first,self.api.calls[-1][2]['random_id']);self.assertEqual(self.s.status()['pending'],0)
 def test_connect_while_disabled_never_sends_message(self):
  self.s.save('vk1.TEST_SECRET_abc','',False);self.s.enqueue('connect');self.s.process_once();self.assertEqual([x[0] for x in self.api.calls],['messages.getConversations'])
  with self.assertRaises(ValueError):self.s.enqueue('test')
 def test_disable_discards_unsent_and_observations(self):
  self.configure();self.api.fail=True;self.s.enqueue('test');self.s.process_once();self.s.observe_fi(False)
  self.s.save('','12345',False);self.clock.now+=1000;self.s.process_once();self.assertEqual(len(self.api.calls),1);self.assertEqual(self.s.status()['pending'],0)
 def test_network_wait_does_not_block_settings_or_panel_status(self):
  started=threading.Event();release=threading.Event()
  def slow(*args):started.set();release.wait(3);return 123
  self.configure();self.s.api=slow;self.s.enqueue('test')
  worker=threading.Thread(target=self.s.process_once);worker.start()
  try:
   self.assertTrue(started.wait(2));before=time.monotonic();self.s.status();self.s.save('','12345',False)
   self.assertLess(time.monotonic()-before,1.5)
  finally:release.set();worker.join(3)
  self.assertFalse(worker.is_alive());self.assertFalse(self.s.status()['enabled'])
 def test_exception_text_with_token_is_not_recorded(self):
  self.configure();self.s.api=lambda *args: (_ for _ in ()).throw(VKError('vk1.TEST_SECRET_abc'));self.s.enqueue('test');self.s.process_once()
  self.assertNotIn('vk1.TEST_SECRET_abc',json.dumps(self.s.status(),ensure_ascii=False))
 def test_invalid_settings_rejected(self):
  for token,peer,enabled in [('bad\ntoken','12',True),('ok','1\r\nabc',True),('ok','0',True),('','',True)]:
   with self.subTest(peer=peer),self.assertRaises(ValueError):self.s.save(token,peer,enabled)

class RequestTest(unittest.TestCase):
 def test_token_sent_only_in_post_body_and_never_url_or_error(self):
  class Opener:
   def open(self,request,timeout):
    self.request=request;return io.BytesIO(b'{"response":123}')
  opener=Opener();self.assertEqual(call_vk('messages.send','secret-token',{'peer_id':'1','random_id':5,'message':'test'},opener),123)
  self.assertNotIn('secret-token',opener.request.full_url);self.assertIn(b'secret-token',opener.request.data);self.assertEqual(opener.request.method,'POST')
  class Bad:
   def open(self,request,timeout):return io.BytesIO(b'{"error":{"error_code":5,"error_msg":"secret-token"}}')
  with self.assertRaises(VKError) as err:call_vk('messages.send','secret-token',{},Bad())
  self.assertNotIn('secret-token',str(err.exception))
if __name__=='__main__':unittest.main()
