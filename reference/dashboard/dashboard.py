#!/usr/bin/env python3
"""Read-only dashboard; the existing manager remains untouched."""
import importlib.util
import hashlib
import hmac
import json
import os
import secrets
from http.cookies import SimpleCookie, CookieError
import pathlib
import shutil
import sqlite3
import subprocess
import threading
import time
import unicodedata
from contextlib import closing
from http.server import ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit
from mfa_store import MfaStore
from pause_proxy import PauseProxy
import fi_metrics
import vk_notifications

BASE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('legacy', BASE / 'vpn-web.py')
legacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legacy)
DB = pathlib.Path(os.environ.get('RJJV_DB', '/root/rjjvpn-dashboard/dashboard.sqlite3'))
AUTH_LOCK = threading.Lock()
CPU_LOCK = threading.Lock()
CPU_PREVIOUS = None
SESSION_IDLE_SECONDS = 30 * 60
SESSION_MAX_SECONDS = 8 * 3600
SESSION_LOCK = threading.Lock()
SESSIONS = {}

def session_create():
    now = time.monotonic()
    token = secrets.token_urlsafe(32)
    with SESSION_LOCK:
        for key, item in list(SESSIONS.items()):
            if now - item[0] >= SESSION_IDLE_SECONDS or now - item[1] >= SESSION_MAX_SECONDS or item[2] != legacy.SESSION_KEY:
                SESSIONS.pop(key, None)
        if len(SESSIONS) >= 1024:
            raise RuntimeError('Too many active sessions')
        SESSIONS[token] = (now, now, legacy.SESSION_KEY)
    return token

def session_revoke(token):
    with SESSION_LOCK:
        SESSIONS.pop(token, None)

def session_valid(token, touch=False):
    if not isinstance(token, str) or len(token) > 128:
        return False
    now = time.monotonic()
    with SESSION_LOCK:
        item = SESSIONS.get(token)
        if item is None:
            return False
        if now < item[0] or now - item[0] >= SESSION_IDLE_SECONDS or now - item[1] >= SESSION_MAX_SECONDS or item[2] != legacy.SESSION_KEY:
            SESSIONS.pop(token, None)
            return False
        if touch:
            SESSIONS[token] = (now, item[1], item[2])
        return True

def config_download_header(name):
    """Safe, portable attachment name; never place raw user input in headers."""
    name = unicodedata.normalize('NFC', name if isinstance(name, str) else '')
    name = ''.join(c if (c.isalnum() or c in ' _-.') and not unicodedata.category(c).startswith('C') else '_' for c in name)
    name = name.strip(' .')[:80].rstrip(' .')
    if not name: name = 'client'
    if name.split('.', 1)[0].upper() in {'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))}:
        name = '_' + name
    filename = name + '.conf'
    ascii_name = ''.join(c if c.isascii() and (c.isalnum() or c in ' _-.') else '_' for c in name).strip(' .') or 'client'
    return f'attachment; filename="{ascii_name}.conf"; filename*=UTF-8\'\'{quote(filename, safe="")}'

def cpu_usage():
    global CPU_PREVIOUS
    try:
        values = [int(n) for n in pathlib.Path('/proc/stat').read_text().splitlines()[0].split()[1:]]
        total, idle = sum(values[:8]), values[3] + values[4]
        with CPU_LOCK:
            previous, CPU_PREVIOUS = CPU_PREVIOUS, (total, idle)
        if previous and total > previous[0]:
            return round(100 * (1 - (idle - previous[1]) / (total - previous[0])), 1)
    except (OSError, ValueError, IndexError): pass
    return None

def initialize_auth():
    DB.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with closing(sqlite3.connect(DB, timeout=10)) as db, db:
        db.execute('CREATE TABLE IF NOT EXISTS auth (id INTEGER PRIMARY KEY CHECK(id=1), salt BLOB NOT NULL, digest BLOB NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS login_audit (at INTEGER NOT NULL, source TEXT NOT NULL, success INTEGER NOT NULL)')
        if 'action' not in {row[1] for row in db.execute('PRAGMA table_info(login_audit)')}:
            db.execute("ALTER TABLE login_audit ADD COLUMN action TEXT NOT NULL DEFAULT 'login'")
        if not db.execute('SELECT 1 FROM auth WHERE id=1').fetchone():
            salt = os.urandom(16)
            digest = hashlib.scrypt(legacy.secret().encode(), salt=salt, n=16384, r=8, p=1)
            db.execute('INSERT INTO auth VALUES (1,?,?)', (salt, digest))
    MfaStore(DB)

def verify_password(password):
    with closing(sqlite3.connect(DB, timeout=10)) as db, db:
        row = db.execute('SELECT salt,digest FROM auth WHERE id=1').fetchone()
    if not row: return False
    digest = hashlib.scrypt(password.encode(), salt=row[0], n=16384, r=8, p=1)
    return hmac.compare_digest(digest, row[1])

def change_password(old_password, new_password, source):
    if len(new_password) < 12 or len(new_password) > 256:
        raise ValueError('Новый пароль должен содержать от 12 до 256 символов')
    with AUTH_LOCK:
        with closing(sqlite3.connect(DB, timeout=10)) as db, db:
            failures = db.execute('SELECT COUNT(*) FROM login_audit WHERE source=? AND success=0 AND at>?', (source, int(time.time())-900)).fetchone()[0]
            if failures >= 5: return False
            good = verify_password(old_password)
            db.execute('INSERT INTO login_audit (at,source,success,action) VALUES (?,?,?,?)', (int(time.time()), source, int(good), 'password'))
            if not good: return False
        salt = os.urandom(16)
        hashed = hashlib.scrypt(new_password.encode(), salt=salt, n=16384, r=8, p=1)
        with closing(sqlite3.connect(DB, timeout=10)) as db, db:
            db.execute('UPDATE auth SET salt=?,digest=? WHERE id=1', (salt, hashed))
        # Revokes all signed sessions, including the caller's.
        legacy.SESSION_KEY = os.urandom(32)
        return True

def command(*args):
    return subprocess.run(args, capture_output=True, text=True, timeout=5, check=True).stdout

def read_peers(interface):
    data = {}
    for kind in ('allowed-ips', 'latest-handshakes', 'transfer'):
        for line in command('awg', 'show', interface, kind).splitlines():
            parts = line.split()
            if len(parts) >= 2:
                data.setdefault(parts[0], {})[kind] = parts[1:]
    return data

def uplink_status(now):
    """Report observed handshakes; a read failure does not prove link failure."""
    try:
        peers = read_peers('awg1')
        handshakes = [int(peer['latest-handshakes'][0]) for peer in peers.values()]
        if any(value < 0 or value > now for value in handshakes):
            raise ValueError('Invalid handshake timestamp')
        last = max(handshakes, default=0)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, IndexError, TypeError):
        return 0, 'unknown'
    if not last:
        return 0, 'no_handshake'
    return last, 'recent' if now - last <= 180 else 'stale'

def client_configs():
    configs = {}
    managed_dir = pathlib.Path('/root/vpn-clients/.managed')
    extra = []
    if managed_dir.is_dir():
        for entry in sorted(managed_dir.glob('*.pub')):
            name = entry.stem
            if not __import__('re').fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,31}', name):
                continue
            extra.append((name, '/root/vpn-clients/' + name + '.conf'))
    for name, path in [('Windows', '/etc/amnezia/amneziawg/windows.conf'), ('example-user', '/root/vpn-clients/example-user.conf')] + extra:
        try:
            section = ''
            for line in pathlib.Path(path).read_text().splitlines():
                line = line.strip()
                if line.startswith('['): section = line.lower()
                if section == '[interface]' and line.lower().startswith('privatekey'):
                    key = line.split('=', 1)[1].strip()
                    result = subprocess.run(['awg', 'pubkey'], input=key+'\n', text=True, capture_output=True, check=True, timeout=5)
                    public_key = result.stdout.strip()
                    # Refuse ambiguous mappings instead of selecting a private configuration arbitrarily.
                    if public_key in configs:
                        configs[public_key] = None
                    else:
                        configs[public_key] = (name, path)
                    break
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
    return {key: value for key, value in configs.items() if value is not None}

def client_names():
    return {key: value[0] for key, value in client_configs().items()}

def snapshot():
    peers = read_peers('awg0')
    names = client_names()
    DB.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    now = int(time.time())
    users = []
    with closing(sqlite3.connect(DB, timeout=10)) as db, db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS peers (public_key TEXT PRIMARY KEY, received INTEGER NOT NULL, sent INTEGER NOT NULL, total_received INTEGER NOT NULL, total_sent INTEGER NOT NULL, sampled_at INTEGER NOT NULL)')
        db.execute('CREATE TABLE IF NOT EXISTS samples (public_key TEXT NOT NULL, at INTEGER NOT NULL, received INTEGER NOT NULL, sent INTEGER NOT NULL, handshake INTEGER NOT NULL)')
        for key, value in peers.items():
            transfer = value.get('transfer', ['0', '0'])
            received, sent = int(transfer[0]), int(transfer[1])
            row = db.execute('SELECT received,sent,total_received,total_sent,sampled_at FROM peers WHERE public_key=?', (key,)).fetchone()
            if row:
                dr = received - row[0] if received >= row[0] else received
                ds = sent - row[1] if sent >= row[1] else sent
                total_received, total_sent = row[2] + dr, row[3] + ds
            else:
                total_received, total_sent = received, sent
                dr, ds = 0, 0
            db.execute('INSERT OR REPLACE INTO peers VALUES (?,?,?,?,?,?)', (key, received, sent, total_received, total_sent, now))
            handshake = int(value.get('latest-handshakes', ['0'])[0])
            if row and (dr or ds or handshake):
                db.execute('INSERT INTO samples VALUES (?,?,?,?,?)', (key, now, dr, ds, handshake))
            elapsed = now - row[4] if row else 0
            users.append({'name': names.get(key, 'Неизвестный клиент'), 'key': key, 'config_available': key in names, 'ip': ', '.join(value.get('allowed-ips', [])), 'handshake': handshake, 'active': bool(handshake and 0 <= now-handshake <= 180), 'from_client': total_received, 'to_client': total_sent, 'from_rate': dr / elapsed if elapsed > 0 else None, 'to_rate': ds / elapsed if elapsed > 0 else None})
        for user in users: user['paused'] = False
        pause_state = 'ok'
        try:
            for item in PauseProxy().list_paused():
                key=item['key']
                if key in peers:
                    pause_state = 'unknown'
                    continue
                prior = db.execute('SELECT total_received,total_sent FROM peers WHERE public_key=?', (key,)).fetchone()
                users.append({'name':names.get(key,'Неизвестный клиент'),'key':key,'config_available':key in names,
                              'ip':item['address'],'handshake':0,'active':False,'paused':True,
                              'from_client':prior[0] if prior else 0,'to_client':prior[1] if prior else 0,
                              'from_rate':None,'to_rate':None})
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
            pause_state = 'unknown'
        periods = {}
        midnight = time.mktime(time.localtime(now)[:3] + (0, 0, 0, 0, 0, -1))
        for label, since in [('today', midnight), ('seven_days', now - 7 * 86400), ('thirty_days', now - 30 * 86400), ('observed', 0)]:
            r, s = db.execute('SELECT COALESCE(SUM(received),0),COALESCE(SUM(sent),0) FROM samples WHERE at >= ?', (since,)).fetchone()
            periods[label] = {'from_client': r, 'to_client': s}
        first_sample = db.execute('SELECT MIN(at) FROM samples').fetchone()[0]
        speed_history = [{'at': bucket * 30, 'from_rate': received / 30, 'to_rate': sent / 30} for bucket, received, sent in db.execute('SELECT CAST(at / 30 AS INTEGER), SUM(received), SUM(sent) FROM samples WHERE at >= ? GROUP BY CAST(at / 30 AS INTEGER) ORDER BY 1', (now - 1800,))]
    last, uplink_state = uplink_status(now)
    def link_up(name):
        try: return bool(int(pathlib.Path('/sys/class/net', name, 'flags').read_text().strip(), 16) & 1)
        except (OSError, ValueError): return False
    try:
        values = {}
        for line in pathlib.Path('/proc/meminfo').read_text().splitlines():
            key, value = line.split(':', 1)
            values[key] = int(value.split()[0])
        memory = round(100 * (1 - values['MemAvailable'] / values['MemTotal']), 1)
    except (OSError, ValueError, KeyError, IndexError, ZeroDivisionError): memory = None
    try:
        disk = shutil.disk_usage('/')
        disk_used = round(disk.used / disk.total * 100, 1)
        uptime = int(float(pathlib.Path('/proc/uptime').read_text().split()[0]))
        load = os.getloadavg()[0]
    except (OSError, AttributeError, ValueError, IndexError, ZeroDivisionError): disk_used = uptime = load = None
    try:
        mem_total = values['MemTotal'] * 1024
        mem_used = (values['MemTotal'] - values['MemAvailable']) * 1024
        swap_total = values['SwapTotal'] * 1024
        swap_used = (values['SwapTotal'] - values['SwapFree']) * 1024
        disk_total, disk_bytes = disk.total, disk.used
    except (KeyError, UnboundLocalError):
        mem_total = mem_used = swap_total = swap_used = disk_total = disk_bytes = None
    fi = fi_metrics.current()
    return {'pause_state': pause_state, 'fi_server': fi['metrics'] if fi else None, 'fi_server_details': fi['details'] if fi else None, 'server_details': {'memory_total': mem_total, 'memory_used': mem_used, 'swap_total': swap_total, 'swap_used': swap_used, 'disk_total': disk_total, 'disk_used': disk_bytes}, 'users': users, 'sampled_at': now, 'uplink_handshake': last, 'uplink_state': uplink_state, 'interfaces': {'awg0': link_up('awg0'), 'awg1': link_up('awg1')}, 'server': {'cpu_pct': cpu_usage(), 'memory_pct': memory, 'disk_pct': disk_used, 'uptime_seconds': uptime, 'load_1m': load}, 'periods': periods, 'first_sample': first_sample, 'speed_history': speed_history}

def collect_forever():
    while True:
        try: snapshot()
        except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError): pass
        time.sleep(30)

class Handler(legacy.Handler):
    def session_token(self):
        try:
            cookie = SimpleCookie()
            cookie.load(self.headers.get('Cookie', ''))
            return cookie['rjjvpn'].value
        except (KeyError, ValueError, TypeError, CookieError):
            return ''

    def authorized(self):
        return session_valid(self.session_token())

    def valid_host(self):
        allowed = {f'{host}:{legacy.PORT}' for host in ('127.0.0.1', 'localhost', '10.99.0.1')}
        if self.headers.get('Host', '').lower() not in allowed:
            self.send_page('Invalid Host', 403, 'text/plain; charset=utf-8')
            return False
        return True

    def valid_origin(self):
        host = self.headers.get('Host', '').lower()
        return self.headers.get('Origin', '') == 'http://' + host

    def login_page(self, error=''):
        message = f'<p style="color:#ff8790">{legacy.esc(error)}</p>' if error else ''
        body = f'''<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Вход — rjjVPN</title>{legacy.STYLE}</head><body><main class="login-wrap"><section class="login-box"><h1 style="display:flex;align-items:center;gap:12px"><img src="/logo.png" alt="" width="56" height="56" style="border-radius:50%;object-fit:cover">rjjVPN</h1><p>Панель управления VPN · Доступ администратора</p>{message}<form method="post" action="/login"><input type="hidden" name="csrf" value="{legacy.CSRF}"><label>Логин</label><input name="username" value="admin" required autocomplete="username"><label>Пароль</label><input name="password" type="password" required autocomplete="current-password"><label>Код 2FA, если включён</label><input name="totp" inputmode="numeric" autocomplete="one-time-code" maxlength="6"><button type="submit">Войти в rjjVPN</button></form><p><small>Доступ только через защищённый VPN</small></p></section></main></body></html>'''
        self.send_page(body)

    def send_page(self, body, status=200, content_type='text/html; charset=utf-8'):
        data = body.encode('utf-8') if isinstance(body, str) else body
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store, private')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ('/brand', '/login'):
            return super().do_GET()
        if path == '/logo.png':
            if not self.valid_host(): return
            return self.send_page((BASE / 'logo.png').read_bytes(), content_type='image/png')
        if not self.guard(): return
        if path == '/api/status':
            try:
                data=snapshot()
                deleter=getattr(self.server,'delete_manager',None)
                for user in data['users']:
                    user['removable']=bool(deleter is not None and deleter.can_delete(user['key']))
                manager=getattr(self.server,'manager',None)
                if manager is not None and hasattr(manager,'registry'):
                    for user in data['users']:
                        record=manager.registry.get(user['key'])
                        if record:
                            user['name']=record['name']; user['config_available']=record['state']=='enabled'
                return self.send_page(json.dumps(data, ensure_ascii=False), content_type='application/json; charset=utf-8')
            except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
                return self.send_page('{"error":"Не удалось получить состояние VPN"}', 503, 'application/json; charset=utf-8')
        if path == '/api/csrf':
            return self.send_page(json.dumps({'csrf': legacy.CSRF}), content_type='application/json; charset=utf-8')
        if path == '/api/mfa/status':
            return self.send_page(json.dumps(MfaStore(DB).status()), content_type='application/json; charset=utf-8')
        if path == '/api/audit':
            with closing(sqlite3.connect(DB, timeout=10)) as db:
                rows = db.execute('SELECT at,source,success,action FROM login_audit ORDER BY rowid DESC LIMIT 100').fetchall()
            return self.send_page(json.dumps([{'at':r[0], 'source':r[1], 'success':bool(r[2]), 'action':r[3]} for r in rows]), content_type='application/json; charset=utf-8')
        if path == '/api/mfa/qr':
            secret = MfaStore(DB).pending_secret()
            if not secret: return self.send_page('Нет ожидающей настройки', 404)
            uri = f'otpauth://totp/{quote("rjjVPN:admin")}?secret={secret}&issuer=rjjVPN&algorithm=SHA1&digits=6&period=30'
            try:
                result = subprocess.run(['qrencode', '-t', 'PNG', '-o', '-'], input=uri.encode(), capture_output=True, check=True, timeout=5)
                return self.send_page(result.stdout, content_type='image/png')
            except (OSError, subprocess.SubprocessError):
                return self.send_page('Не удалось создать QR', 503)
        if path == '/dashboard.js':
            return self.send_page((BASE / 'dashboard.js').read_bytes(), content_type='text/javascript; charset=utf-8')
        if path in ('/api/config', '/api/qr'):
            key = parse_qs(urlsplit(self.path).query).get('key', [''])[0]
            try:
                config = client_configs().get(key)
                manager=getattr(self.server,'manager',None)
                record=manager.registry.get(key) if manager is not None and hasattr(manager,'registry') else None
                if key not in read_peers('awg0') or (not config and not record):
                    return self.send_page('Конфигурация недоступна', 404)
                data = manager.vault.read(record['id']) if record and record['state']=='enabled' else (pathlib.Path(config[1]).read_bytes() if config else None)
                if data is None: return self.send_page('Конфигурация недоступна',404)
                if path == '/api/qr':
                    qr = subprocess.run(['qrencode', '-t', 'PNG', '-o', '-'], input=data, capture_output=True, check=True, timeout=5)
                    return self.send_page(qr.stdout, content_type='image/png')
                self.send_response(200)
                self.send_header('Content-Type', 'application/octet-stream')
                name = record.get('name') if record and record.get('state') == 'enabled' else (config[0] if config else None)
                self.send_header('Content-Disposition', config_download_header(name))
                self.send_header('Cache-Control', 'no-store, private')
                self.send_header('X-Content-Type-Options', 'nosniff')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers(); self.wfile.write(data)
                return
            except (OSError, ValueError, subprocess.SubprocessError):
                return self.send_page('Конфигурация недоступна', 404)
        if path == '/':
            return self.send_page((BASE / 'dashboard.html').read_bytes())
        return self.send_page('Не найдено', 404)

    def do_POST(self):
        if urlsplit(self.path).path == '/login':
            if not self.valid_host(): return
            if not self.valid_origin():
                return self.send_page('Недопустимый источник', 403)
            if self.headers.get('Content-Type', '').split(';', 1)[0] != 'application/x-www-form-urlencoded':
                return self.send_page('Неверный формат', 415)
            try:
                size = int(self.headers.get('Content-Length', '-1'))
                if not 0 <= size <= 2048: raise ValueError()
                form = parse_qs(self.rfile.read(size).decode('utf-8'), keep_blank_values=True)
            except (ValueError, UnicodeDecodeError):
                return self.send_page('Неверные данные', 400)
            if not hmac.compare_digest(form.get('csrf', [''])[0], legacy.CSRF):
                return self.send_page('Неверный CSRF', 403)
            source, now = self.client_address[0], int(time.time())
            with AUTH_LOCK:
                with closing(sqlite3.connect(DB, timeout=10)) as db, db:
                    failures = db.execute('SELECT COUNT(*) FROM login_audit WHERE source=? AND success=0 AND at>?', (source, now-900)).fetchone()[0]
                    if failures >= 5:
                        return self.login_page('Слишком много попыток. Повторите позднее.')
                    good = hmac.compare_digest(form.get('username', [''])[0], 'admin') and verify_password(form.get('password', [''])[0])
                    if good and MfaStore(DB).status()['enabled']:
                        good = MfaStore(DB).consume(form.get('totp', [''])[0])
                    db.execute('INSERT INTO login_audit (at,source,success,action) VALUES (?,?,?,?)', (now, source, int(good), 'login'))
            if not good:
                return self.login_page('Неверный логин или пароль')
            token = session_create()
            self.send_response(303)
            self.send_header('Location', '/')
            self.send_header('Set-Cookie', f'rjjvpn={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        if urlsplit(self.path).path == '/api/logout':
            if not self.guard(): return
            if not self.valid_origin(): return self.send_page('Недопустимый источник', 403)
            if self.headers.get('Content-Type', '').split(';', 1)[0] != 'application/x-www-form-urlencoded': return self.send_page('Неверный формат', 415)
            try:
                size = int(self.headers.get('Content-Length', '-1'))
                if not 0 <= size <= 256: raise ValueError()
                form = parse_qs(self.rfile.read(size).decode('utf-8'), keep_blank_values=True)
            except (ValueError, UnicodeDecodeError): return self.send_page('Неверные данные', 400)
            if not hmac.compare_digest(form.get('csrf', [''])[0], legacy.CSRF): return self.send_page('Неверный CSRF', 403)
            session_revoke(self.session_token())
            self.send_response(303)
            self.send_header('Location', '/login')
            self.send_header('Set-Cookie', 'rjjvpn=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        if urlsplit(self.path).path == '/api/activity':
            if not self.guard(): return
            if not self.valid_origin(): return self.send_page('Недопустимый источник', 403)
            if self.headers.get('Content-Type', '').split(';', 1)[0] != 'application/x-www-form-urlencoded': return self.send_page('Неверный формат', 415)
            try:
                size = int(self.headers.get('Content-Length', '-1'))
                if not 0 <= size <= 256: raise ValueError()
                form = parse_qs(self.rfile.read(size).decode('utf-8'), keep_blank_values=True)
            except (ValueError, UnicodeDecodeError): return self.send_page('Неверные данные', 400)
            if not hmac.compare_digest(form.get('csrf', [''])[0], legacy.CSRF): return self.send_page('Неверный CSRF', 403)
            if not session_valid(self.session_token(), touch=True): return self.send_page('Сессия истекла', 401)
            return self.send_page('ok', content_type='text/plain; charset=utf-8')
        if urlsplit(self.path).path in ('/api/mfa/start', '/api/mfa/confirm', '/api/mfa/disable'):
            if not self.guard(): return
            if not self.valid_origin(): return self.send_page('Недопустимый источник', 403)
            if self.headers.get('Content-Type', '').split(';', 1)[0] != 'application/x-www-form-urlencoded': return self.send_page('Неверный формат', 415)
            try:
                size = int(self.headers.get('Content-Length', '-1'))
                if not 0 <= size <= 2048: raise ValueError()
                form = parse_qs(self.rfile.read(size).decode('utf-8'), keep_blank_values=True)
            except (ValueError, UnicodeDecodeError): return self.send_page('Неверные данные', 400)
            if not hmac.compare_digest(form.get('csrf', [''])[0], legacy.CSRF): return self.send_page('Неверный CSRF', 403)
            path = urlsplit(self.path).path; source = self.client_address[0]; now = int(time.time()); result = None
            with AUTH_LOCK:
                with closing(sqlite3.connect(DB, timeout=10)) as db:
                    failures = db.execute('SELECT COUNT(*) FROM login_audit WHERE source=? AND success=0 AND at>?', (source, now-900)).fetchone()[0]
                if failures >= 5: return self.send_page('Слишком много попыток', 429)
                mfa = MfaStore(DB)
                try:
                    if path == '/api/mfa/start':
                        good = verify_password(form.get('password', [''])[0])
                        if good: result = {'secret': mfa.begin()}
                    elif path == '/api/mfa/confirm':
                        good = mfa.confirm(form.get('code', [''])[0])
                    else:
                        good = verify_password(form.get('password', [''])[0]) and mfa.disable(form.get('code', [''])[0])
                except ValueError:
                    return self.send_page('Неверное состояние 2FA', 409)
                with closing(sqlite3.connect(DB, timeout=10)) as db, db:
                    db.execute('INSERT INTO login_audit (at,source,success,action) VALUES (?,?,?,?)', (now, source, int(bool(good)), path.rsplit('/',1)[-1]))
                if good and path != '/api/mfa/start': legacy.SESSION_KEY = os.urandom(32)
            if not good: return self.send_page('Неверный пароль или код', 403)
            return self.send_page(json.dumps(result or {'ok': True}), content_type='application/json; charset=utf-8')
        if urlsplit(self.path).path == '/api/password':
            if not self.guard(): return
            if not self.valid_origin():
                return self.send_page('Недопустимый источник', 403)
            if self.headers.get('Content-Type', '').split(';', 1)[0] != 'application/x-www-form-urlencoded':
                return self.send_page('Неверный формат', 415)
            try:
                size = int(self.headers.get('Content-Length', '-1'))
                if not 0 <= size <= 2048: raise ValueError()
                form = parse_qs(self.rfile.read(size).decode('utf-8'), keep_blank_values=True)
                if not hmac.compare_digest(form.get('csrf', [''])[0], legacy.CSRF):
                    return self.send_page('Неверный CSRF', 403)
                if form.get('new', [''])[0] != form.get('confirm', [''])[0]:
                    return self.send_page('Пароли не совпадают', 400)
                if not change_password(form.get('old', [''])[0], form.get('new', [''])[0], self.client_address[0]):
                    return self.send_page('Текущий пароль неверен', 403)
            except (ValueError, UnicodeDecodeError):
                return self.send_page('Неверные данные или длина пароля', 400)
            return self.send_page('Пароль изменён. Войдите заново.')
        return self.send_page('Управление отключено', 405)

if __name__ == '__main__':
    port = int(os.environ.get('RJJV_PORT', '8876'))
    bind = os.environ.get('RJJV_BIND', '127.0.0.1')
    if bind not in ('127.0.0.1', '10.99.0.1'):
        raise SystemExit('Binding is restricted to loopback or the private VPN address')
    legacy.PORT = port
    initialize_auth()
    from staff_store import StaffStore
    StaffStore(DB).initialize()
    threading.Thread(target=collect_forever, daemon=True).start()
    threading.Thread(target=fi_metrics.run, daemon=True).start()
    threading.Thread(target=vk_notifications.SERVICE.run, daemon=True).start()
    import sys
    sys.modules['dashboard'] = sys.modules['__main__']
    from manager_bridge import ManagerHandler
    from safe_delete_proxy import LegacyDeletionProxy
    server = ThreadingHTTPServer((bind, port), ManagerHandler)
    server.delete_manager = LegacyDeletionProxy()
    server.serve_forever()
