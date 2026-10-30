"""Durable switch state; caller must hold the shared VPN manager lock."""
import json
import os
import pathlib
import sqlite3
import stat
from contextlib import closing

class SwitchStore:
 def __init__(self,path):
  self.path=pathlib.Path(path)
  self.path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
  if os.name != 'nt':
   info=self.path.parent.lstat()
   if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode & 0o077: raise ValueError('Unsafe state directory')
  flags=os.O_RDWR|os.O_CREAT|getattr(os,'O_NOFOLLOW',0)
  fd=os.open(self.path,flags,0o600)
  try:
   info=os.fstat(fd)
   if not stat.S_ISREG(info.st_mode) or (os.name != 'nt' and (info.st_uid!=os.geteuid() or info.st_mode & 0o077)): raise ValueError('Unsafe state file')
  finally: os.close(fd)
  with self._db() as db:
   db.execute('CREATE TABLE IF NOT EXISTS paused (public_key TEXT PRIMARY KEY, snapshot TEXT NOT NULL)')
   db.execute('CREATE TABLE IF NOT EXISTS pending (id INTEGER PRIMARY KEY CHECK (id=1), entry TEXT NOT NULL)')
 def _db(self):
  db=sqlite3.connect(self.path,timeout=10,isolation_level=None)
  db.execute('PRAGMA synchronous=FULL')
  db.execute('PRAGMA busy_timeout=10000')
  return closing(db)
 @staticmethod
 def _encode(data): return json.dumps(data,sort_keys=True,separators=(',',':'))
 def pending(self):
  with self._db() as db: row=db.execute('SELECT entry FROM pending WHERE id=1').fetchone()
  return json.loads(row[0]) if row else None
 def get(self,key):
  with self._db() as db: row=db.execute('SELECT snapshot FROM paused WHERE public_key=?',(key,)).fetchone()
  return json.loads(row[0]) if row else None
 def list_paused(self):
  with self._db() as db: rows=db.execute('SELECT snapshot FROM paused ORDER BY public_key').fetchall()
  return [json.loads(row[0]) for row in rows]
 def begin(self,entry):
  with self._db() as db:
   db.execute('BEGIN IMMEDIATE')
   try:
    db.execute('INSERT INTO pending(id,entry) VALUES(1,?)',(self._encode(entry),));db.execute('COMMIT')
   except Exception:
    db.execute('ROLLBACK');raise
 def commit(self,entry):
  with self._db() as db:
   db.execute('BEGIN IMMEDIATE')
   try:
    if db.execute('SELECT entry FROM pending WHERE id=1').fetchone() != (self._encode(entry),): raise ValueError('Journal conflict')
    if entry['action']=='pause':
     db.execute('INSERT INTO paused(public_key,snapshot) VALUES (?,?)',(entry['public_key'],self._encode(entry['snapshot'])))
    elif entry['action']=='resume':
     if db.execute('DELETE FROM paused WHERE public_key=?',(entry['public_key'],)).rowcount!=1: raise ValueError('Paused peer missing')
    else: raise ValueError('Invalid action')
    db.execute('DELETE FROM pending WHERE id=1');db.execute('COMMIT')
   except Exception:
    db.execute('ROLLBACK');raise
 def rollback(self,entry):
  with self._db() as db:
   db.execute('BEGIN IMMEDIATE')
   try:
    if db.execute('SELECT entry FROM pending WHERE id=1').fetchone() != (self._encode(entry),): raise ValueError('Journal conflict')
    db.execute('DELETE FROM pending WHERE id=1');db.execute('COMMIT')
   except Exception:
    db.execute('ROLLBACK');raise
