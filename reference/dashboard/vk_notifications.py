"""VK community notifications; all network work runs in a background thread."""
import datetime
import json
import os
import pathlib
import queue
import re
import secrets
import sqlite3
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import closing
try:
    from zoneinfo import ZoneInfo
except ImportError:
    ZoneInfo = None

API_URL = 'https://api.vk.com/method/'
API_VERSION = '5.199'
FI_COMPONENT = 'FI VPS: получение метрик по SSH'

class VKError(RuntimeError):
    pass

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def safe_time(timestamp=None):
    now = datetime.datetime.fromtimestamp(timestamp or time.time(), datetime.timezone.utc)
    try:
        if ZoneInfo: now = now.astimezone(ZoneInfo('Europe/Moscow'))
        else: now = now.astimezone()
    except Exception:
        now = now.astimezone()
    return now.strftime('%d.%m.%Y %H:%M %Z')

def call_vk(method, token, params, opener=None):
    if method not in ('messages.send', 'messages.getConversations'):
        raise VKError('Недопустимый метод VK')
    data = urllib.parse.urlencode({**params, 'access_token':token, 'v':API_VERSION}).encode('utf-8')
    request = urllib.request.Request(API_URL + method, data=data, method='POST', headers={'Content-Type':'application/x-www-form-urlencoded', 'Accept':'application/json'})
    opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=8) as response:
            body = response.read(65537)
        if len(body) > 65536: raise VKError('Ответ VK слишком большой')
        result = json.loads(body.decode('utf-8'))
        if not isinstance(result, dict): raise VKError('Некорректный ответ VK')
        if 'error' in result:
            value = result['error']
            code = value.get('error_code') if isinstance(value, dict) else None
            if isinstance(code, int) and 0 < code < 100000:
                raise VKError('VK API: код ошибки ' + str(code))
            raise VKError('Ошибка VK API')
        if 'response' not in result: raise VKError('Некорректный ответ VK')
        return result['response']
    except VKError:
        raise
    except urllib.error.HTTPError as exc:
        raise VKError('VK HTTP: код ' + str(exc.code) if isinstance(exc.code,int) else 'Ошибка VK HTTP') from None
    except (OSError, urllib.error.URLError, TimeoutError):
        raise VKError('VK недоступен или истекло время ожидания') from None
    except (ValueError, UnicodeError, TypeError):
        raise VKError('Некорректный ответ VK') from None

class VKNotifications:
    def __init__(self, root='/root/rjjvpn-dashboard', clock=time.time, api=call_vk):
        self.root=pathlib.Path(root)
        self.config_path=self.root/'vk-notifications.json'
        self.db_path=self.root/'vk-notifications.sqlite3'
        self.clock=clock; self.api=api; self.observations=queue.Queue(maxsize=128)
        self.pending_observation=None; self.observations_lost=threading.Event()
        self.guard=threading.RLock(); self.wake=threading.Event()

    def _prepare_root(self):
        self.root.mkdir(mode=0o700,parents=True,exist_ok=True)
        info=self.root.lstat()
        if not stat.S_ISDIR(info.st_mode): raise VKError('Небезопасный каталог настроек')
        if os.name!='nt' and (info.st_uid!=os.geteuid() or info.st_mode & 0o077): raise VKError('Небезопасные права каталога настроек')

    def _read_config(self):
        if not self.config_path.exists() and not self.config_path.is_symlink():
            return {'enabled':False,'peer_id':'','token':'','generation':''}
        flags=os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)
        fd=os.open(self.config_path,flags)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size>8192 or (os.name!='nt' and (info.st_uid!=os.geteuid() or info.st_mode & 0o077)):
                raise VKError('Небезопасный файл настроек')
            with os.fdopen(fd,'r',encoding='utf-8') as stream:
                fd=-1; cfg=json.load(stream)
        finally:
            if fd!=-1: os.close(fd)
        if not isinstance(cfg,dict): raise VKError('Некорректные настройки')
        return cfg

    def _db(self):
        self._prepare_root()
        if self.db_path.is_symlink(): raise VKError('Небезопасная база уведомлений')
        fd=os.open(self.db_path,os.O_RDWR|os.O_CREAT|getattr(os,'O_NOFOLLOW',0),0o600)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or (os.name!='nt' and (info.st_uid!=os.geteuid() or info.st_mode & 0o077)):
                raise VKError('Небезопасные права базы уведомлений')
        finally: os.close(fd)
        db=sqlite3.connect(self.db_path,timeout=1,isolation_level=None)
        db.execute('PRAGMA synchronous=FULL')
        db.execute('CREATE TABLE IF NOT EXISTS event_state (name TEXT NOT NULL, generation TEXT NOT NULL, failures INTEGER NOT NULL, incident INTEGER NOT NULL, PRIMARY KEY(name,generation))')
        db.execute('CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, generation TEXT NOT NULL, kind TEXT NOT NULL, message TEXT NOT NULL, random_id INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_attempt REAL NOT NULL DEFAULT 0)')
        db.execute('CREATE TABLE IF NOT EXISTS delivery_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, kind TEXT NOT NULL, outcome TEXT NOT NULL, error TEXT NOT NULL)')
        return closing(db)

    def save(self, token, peer_id, enabled):
        if not isinstance(token,str) or len(token)>4096 or any(ord(c)<33 or ord(c)>126 for c in token): raise ValueError('Некорректный токен')
        if not isinstance(peer_id,str) or len(peer_id)>20: raise ValueError('Некорректный peer_id')
        peer_id=peer_id.strip()
        if peer_id:
            try: peer=int(peer_id)
            except ValueError: raise ValueError('peer_id должен быть числом') from None
            if peer==0 or not -(2**63)<peer<2**63: raise ValueError('Некорректный peer_id')
            peer_id=str(peer)
        with self.guard:
            self._prepare_root(); old=self._read_config()
            token=token or old.get('token','')
            if enabled and (not token or not peer_id): raise ValueError('Для включения укажите токен и peer_id')
            changed=(token!=old.get('token','') or peer_id!=old.get('peer_id','') or bool(enabled)!=bool(old.get('enabled',False)))
            cfg={'token':token,'peer_id':peer_id,'enabled':bool(enabled), 'generation':secrets.token_hex(16) if changed else old.get('generation','')}
            tmp=self.root/('.vk-notifications-'+secrets.token_hex(12)+'.tmp')
            fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
            try:
                with os.fdopen(fd,'w',encoding='utf-8') as stream:
                    fd=-1;json.dump(cfg,stream,ensure_ascii=False);stream.flush();os.fsync(stream.fileno())
                os.replace(tmp,self.config_path)
                if os.name!='nt':
                    directory=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY)
                    try: os.fsync(directory)
                    finally: os.close(directory)
            finally:
                if fd!=-1:os.close(fd)
                if tmp.exists():tmp.unlink()
            if changed:
                self.pending_observation=None; self.observations_lost.clear()
                while True:
                    try: self.observations.get_nowait()
                    except queue.Empty: break
                with self._db() as db:
                    db.execute('BEGIN IMMEDIATE')
                    try:
                        db.execute('DELETE FROM outbox');db.execute('DELETE FROM event_state');db.execute('COMMIT')
                    except Exception:
                        db.execute('ROLLBACK');raise
            self.wake.set()

    def status(self):
        with self.guard:
            self._prepare_root();cfg=self._read_config()
            with self._db() as db:
                rows=db.execute('SELECT at,kind,outcome,error FROM delivery_log ORDER BY id DESC LIMIT 15').fetchall()
                success=db.execute("SELECT at FROM delivery_log WHERE outcome='ok' AND kind IN ('alarm','recovery','test') ORDER BY id DESC LIMIT 1").fetchone()
                failure=db.execute("SELECT at,error FROM delivery_log WHERE outcome='error' ORDER BY id DESC LIMIT 1").fetchone()
                pending=db.execute('SELECT count(*) FROM outbox WHERE generation=?',(cfg.get('generation',''),)).fetchone()[0]
            return {'enabled':bool(cfg.get('enabled',False)),'peer_id':cfg.get('peer_id',''), 'token_configured':bool(cfg.get('token','')),
                    'last_success':safe_time(success[0]) if success else None,
                    'last_error':{'time':safe_time(failure[0]),'message':failure[1]} if failure else None,
                    'pending':pending,'log':[{'time':safe_time(at),'kind':kind,'outcome':outcome,'error':err} for at,kind,outcome,err in rows],
                    'supported_events':['Недоступны метрики FI по существующей SSH-проверке']}

    def enqueue(self, kind):
        if kind not in ('test','connect'): raise ValueError('Неизвестное действие')
        with self.guard:
            self._prepare_root();cfg=self._read_config()
            if not cfg.get('token'): raise ValueError('Сначала сохраните токен')
            if kind=='test' and (not cfg.get('enabled') or not cfg.get('peer_id')): raise ValueError('Сначала включите уведомления и сохраните peer_id')
            message='Проверка уведомлений rjjVPN · '+safe_time(self.clock()) if kind=='test' else ''
            with self._db() as db:
                if db.execute('SELECT COUNT(*) FROM outbox').fetchone()[0]>=30: raise ValueError('Очередь уведомлений заполнена')
                if db.execute('SELECT 1 FROM outbox WHERE kind=? AND generation=?',(kind,cfg.get('generation',''))).fetchone(): raise ValueError('Проверка уже выполняется')
                db.execute('INSERT INTO outbox(generation,kind,message,random_id) VALUES(?,?,?,?)',(cfg.get('generation',''),kind,message,secrets.randbelow(2**31-1)+1))
            self.wake.set()

    def observe_fi(self, ok):
        try:self.observations.put_nowait(bool(ok));self.wake.set()
        except queue.Full:self.observations_lost.set();self.wake.set()

    def _record_observation(self, ok):
        with self.guard:
            cfg=self._read_config()
            if not cfg.get('enabled'): return
            with self._db() as db:
                db.execute('BEGIN IMMEDIATE')
                try:
                    row=db.execute("SELECT failures,incident FROM event_state WHERE name='fi_metrics' AND generation=?",(cfg.get('generation',''),)).fetchone()
                    failures,incident=row if row else (0,0)
                    kind=None
                    if ok is None:
                        failures=0
                    elif ok:
                        failures=0
                        if incident:kind='recovery';incident=0
                    else:
                        failures=min(failures+1,3)
                        if failures>=3 and not incident:kind='alarm';incident=1
                    if kind:
                        if db.execute('SELECT COUNT(*) FROM outbox').fetchone()[0]>=30:
                            db.execute('ROLLBACK');return
                        stamp=safe_time(self.clock())
                        message=(f'🔴 rjjVPN — АВАРИЯ\n\nКомпонент: {FI_COMPONENT}\nСобытие: три раза не удалось получить метрики. Причина не установлена.\nВремя: {stamp}\nСтатус: требуется проверка' if kind=='alarm' else f'🟢 rjjVPN — ВОССТАНОВЛЕНО\n\nКомпонент: {FI_COMPONENT}\nВремя восстановления: {stamp}')
                        db.execute('INSERT INTO outbox(generation,kind,message,random_id) VALUES(?,?,?,?)',(cfg.get('generation',''),kind,message,secrets.randbelow(2**31-1)+1))
                    db.execute("INSERT OR REPLACE INTO event_state(name,generation,failures,incident) VALUES('fi_metrics',?,?,?)",(cfg.get('generation',''),failures,incident))
                    db.execute('COMMIT')
                except Exception:
                    db.execute('ROLLBACK');raise

    def process_once(self):
        with self.guard:
            if self.observations_lost.is_set():
                self.observations_lost.clear()
                self.pending_observation=None
                while True:
                    try:self.observations.get_nowait()
                    except queue.Empty:break
                # Lost observations break the sequence; never infer recovery.
                try:self._record_observation(None)
                except Exception:
                    self.observations_lost.set()
                    raise
            while True:
                if self.pending_observation is None:
                    try:self.pending_observation=self.observations.get_nowait()
                    except queue.Empty:break
                self._record_observation(self.pending_observation)
                self.pending_observation=None
            cfg=self._read_config()
            with self._db() as db:
                db.execute('DELETE FROM outbox WHERE generation<>?',(cfg.get('generation',''),))
                job=db.execute("SELECT id,kind,message,random_id,attempts FROM outbox WHERE generation=? AND next_attempt<=? AND (kind IN ('connect','test') OR id=(SELECT MIN(id) FROM outbox WHERE generation=? AND kind IN ('alarm','recovery'))) ORDER BY CASE WHEN kind='connect' THEN 0 WHEN kind='test' THEN 1 ELSE 2 END,id LIMIT 1",(cfg.get('generation',''),self.clock(),cfg.get('generation',''))).fetchone()
                if not job:return
            if not cfg.get('token') or (job[1]!='connect' and (not cfg.get('enabled') or not cfg.get('peer_id'))):return
            # Network access must not hold the lock used by web requests.
            token,peer=cfg['token'],cfg.get('peer_id','')
        error=''
        try:
            if job[1]=='connect':
                answer=self.api('messages.getConversations',token,{'count':1})
                if not isinstance(answer,dict):raise VKError('Некорректный ответ VK')
            else:
                answer=self.api('messages.send',token,{'peer_id':peer,'random_id':job[3],'message':job[2]})
                if not isinstance(answer,int) or isinstance(answer,bool) or answer<=0:raise VKError('VK не подтвердил отправку')
        except Exception as exc:
            message=str(exc) if isinstance(exc,VKError) else ''
            fixed={'Недопустимый метод VK','Ответ VK слишком большой','Некорректный ответ VK','Ошибка VK API','Ошибка VK HTTP','VK недоступен или истекло время ожидания','VK не подтвердил отправку'}
            error=message if message in fixed or re.fullmatch(r'VK (?:API: код ошибки|HTTP: код) [0-9]{1,5}',message) else 'Не удалось связаться с VK'
        with self.guard:
            # An administrator may have changed or disabled settings while the request was running.
            with self._db() as db:
                if not db.execute('SELECT 1 FROM outbox WHERE id=? AND generation=?',(job[0],cfg.get('generation',''))).fetchone():return
                db.execute('BEGIN IMMEDIATE')
                try:
                    db.execute('INSERT INTO delivery_log(at,kind,outcome,error) VALUES(?,?,?,?)',(self.clock(),job[1],'error' if error else 'ok',error))
                    db.execute('DELETE FROM delivery_log WHERE id NOT IN (SELECT id FROM delivery_log ORDER BY id DESC LIMIT 100)')
                    if error:
                        delay=min(3600,30*(2**min(job[4],7)))
                        db.execute('UPDATE outbox SET attempts=attempts+1,next_attempt=? WHERE id=?',(self.clock()+delay,job[0]))
                    else:db.execute('DELETE FROM outbox WHERE id=?',(job[0],))
                    db.execute('COMMIT')
                except Exception:db.execute('ROLLBACK');raise

    def run(self):
        while True:
            try:self.process_once()
            except Exception:pass
            self.wake.wait(5);self.wake.clear()

SERVICE=VKNotifications()
