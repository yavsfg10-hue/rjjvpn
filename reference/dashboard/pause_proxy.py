"""UI adapter for staged per-client switch; only operates via locked CLI."""
import json
import pathlib
import sqlite3
import subprocess
from contextlib import closing
from urllib.parse import quote
from peer_model import validate_key
from safe_delete_storage import _read_file

class PauseProxy:
 def __init__(self,db='/root/rjjvpn-dashboard/pause/state.sqlite3',cli='/root/rjjvpn-dashboard/app/pause_cli.py'):
  self.db=pathlib.Path(db);self.cli=pathlib.Path(cli)
 def list_paused(self):
  if self.db.is_symlink(): raise ValueError('Unsafe pause database')
  if not self.db.exists(): return []
  _read_file(self.db,64*1024*1024)
  uri='file:'+quote(str(self.db),safe='/')+'?mode=ro'
  with closing(sqlite3.connect(uri,uri=True,timeout=5)) as conn:
   if conn.execute('PRAGMA quick_check').fetchone()[0]!='ok':raise ValueError('Pause state integrity failure')
   if conn.execute('SELECT 1 FROM pending LIMIT 1').fetchone():raise ValueError('Pending switch requires recovery')
   rows=conn.execute('SELECT public_key,snapshot FROM paused').fetchall()
  result=[]
  for key,raw in rows:
   snap=json.loads(raw);validate_key(key)
   if snap.get('public_key')!=key:raise ValueError('Pause state mismatch')
   result.append({'key':key,'address':snap['address']})
  return result
 def available(self): return self.cli.is_file()
 def change(self,key,action):
  validate_key(key)
  if action not in ('pause','resume'):raise ValueError('Invalid switch action')
  try:
   p=subprocess.run(['/usr/bin/python3',str(self.cli),'--'+action,key],capture_output=True,timeout=90,check=False)
   return p.returncode==0 and p.stdout.strip()==b'SWITCH_OK'
  except (OSError,subprocess.SubprocessError):return False
