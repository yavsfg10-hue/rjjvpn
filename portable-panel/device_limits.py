"""Policy checks based on existing cumulative per-peer counters."""
import hmac
import io
import json
import sqlite3
import time
from contextlib import closing
from urllib.parse import parse_qs, urlsplit

from staff_store import validate_key


def initialize(path):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS device_limits(
            key TEXT PRIMARY KEY, cap INTEGER, expiry INTEGER, monthly INTEGER,
            baseline INTEGER, month TEXT, held INTEGER)""")


def month(now):
    return time.strftime('%Y-%m', time.gmtime(now))


def reason(cap, used, expiry, now):
    if expiry and expiry <= now:
        return 'expired'
    if cap and used >= cap:
        return 'traffic'
    return ''


def total(user):
    return user['from_client'] + user['to_client']


def save(path, user, form, now):
    key = validate_key(user['key'])
    cap = int(form.get('cap') or 0)
    expiry = int(form.get('expiry') or 0)
    monthly = int(cap > 0 and form.get('monthly') == '1')
    if not 0 <= cap <= 10**15 or not 0 <= expiry <= 4102444800:
        raise ValueError()
    with closing(sqlite3.connect(path)) as db, db:
        old = db.execute('SELECT cap,expiry,baseline,month,held FROM device_limits WHERE key=?', (key,)).fetchone()
        if expiry and expiry <= now and (not old or expiry != old[1]):
            raise ValueError()
        baseline = total(user)
        if old and old[0] and cap and form.get('reset') != '1':
            baseline = old[2]
        held = old[4] if old else 0
        if not (cap or expiry or held):
            db.execute('DELETE FROM device_limits WHERE key=?', (key,))
        else:
            db.execute('INSERT OR REPLACE INTO device_limits VALUES(?,?,?,?,?,?,?)',
                       (key,cap,expiry,monthly,baseline,month(now),held))


def check(path, data, switch, now):
    """Only resume a peer if this controller successfully paused it."""
    with closing(sqlite3.connect(path)) as db, db:
        rules = {row[0]:row[1:] for row in db.execute(
            'SELECT key,cap,expiry,monthly,baseline,month,held FROM device_limits')}
        for user in data['users']:
            key = user['key']
            if key not in rules:
                continue
            cap, expiry, monthly, baseline, period, held = rules[key]
            if monthly and month(now) > period:
                baseline = total(user)
                db.execute('UPDATE device_limits SET baseline=?,month=? WHERE key=?',
                           (baseline,month(now),key))
                db.commit()
            used = max(0,total(user)-baseline) if cap else 0
            why = reason(cap,used,expiry,now)
            info = user['limits'] = dict(cap=cap,used=used,expiry=expiry,monthly=monthly,reason=why)
            paused = user.get('paused',False)
            if not paused and held:
                held = 0
                db.execute('UPDATE device_limits SET held=0 WHERE key=?',(key,))
                db.commit()
            if why and not paused:
                action = 'pause'
            elif not why and held and paused:
                action = 'resume'
            else:
                continue
            if not user.get('manageable') or data.get('pause_state','ok') != 'ok':
                info['failed'] = True
                continue
            try:
                switch(key, action)
            except Exception as error:
                print('limit switch failed',type(error).__name__,flush=True)
                info['failed'] = True
                continue
            paused = action == 'pause'
            user.update(paused=paused,active=False,config_available=not paused,
                        handshake=0,from_rate=None,to_rate=None)
            db.execute('UPDATE device_limits SET held=? WHERE key=?',(int(paused),key))
            if paused:
                db.execute('UPDATE peers SET received=0,sent=0 WHERE public_key=?',(key,))
            if not cap and not expiry:
                db.execute('DELETE FROM device_limits WHERE key=?',(key,))
                user.pop('limits')
            db.commit()


def handler(base, panel):
    class LimitsHandler(base):
        def do_POST(self):
            route = urlsplit(self.path).path
            if route not in ('/api/users/limits','/api/users/switch','/api/users/resume',
                             '/api/users/pause','/api/users/delete'):
                return super().do_POST()
            if not self.guard():
                return
            if not self.valid_origin():
                return self.send_page('Недопустимый источник',403)
            if self.headers.get('Content-Type','').split(';')[0] != 'application/x-www-form-urlencoded':
                return self.send_page('Неверный формат',415)
            try:
                size = int(self.headers.get('Content-Length','-1'))
                if not 0 <= size <= 2048:
                    raise ValueError()
                raw = self.rfile.read(size)
                fields = parse_qs(raw.decode(),keep_blank_values=True)
                if any(len(v)!=1 for v in fields.values()):
                    raise ValueError()
                form = {k:v[0] for k,v in fields.items()}
                if not hmac.compare_digest(form.get('csrf',''),panel.legacy.CSRF):
                    return self.send_page('Неверный CSRF',403)
                key = validate_key(form.get('key',''))
                with panel.mutation_lock:
                    editing = route.endswith('/limits')
                    if editing or route.endswith('/resume') or form.get('action')=='resume':
                        data = panel.cached_status()
                        user = next((u for u in data['users'] if u['key']==key),None)
                        if not user or not user.get('manageable') or data.get('pause_state','ok')!='ok':
                            return self.send_page('Проверьте состояние устройства',409)
                        if editing:
                            if user['ip'].split('/')[0] == self.client_address[0]:
                                return self.send_page('Войдите с другого устройства',403)
                            save(panel.DB,user,form,int(time.time()))
                            panel.update_status()
                            return self.send_page(json.dumps({'ok':True}),200,'application/json')
                        if user.get('limits',{}).get('reason'):
                            return self.send_page('Сначала продлите доступ или измените лимит',409)
                    stream = self.rfile
                    try:
                        self.rfile = io.BytesIO(raw)
                        return super().do_POST()
                    finally:
                        self.rfile = stream
            except (TypeError,ValueError,UnicodeError):
                return self.send_page('Проверьте лимит и дату окончания доступа',400)
            except (sqlite3.Error,OSError):
                return self.send_page('Не удалось проверить ограничения',503)
    return LimitsHandler
