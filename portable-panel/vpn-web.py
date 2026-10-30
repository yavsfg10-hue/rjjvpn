#!/usr/bin/env python3
"""SSH-tunnel-only AmneziaWG web manager. Python standard library."""
import base64
import hmac
import html
import ipaddress
import json
import os
import pathlib
import re
import secrets
import subprocess
import hashlib
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

BRAND = pathlib.Path(__file__).resolve().parent / 'rjjvpn-bg.webp'
ROOT = pathlib.Path('/root/vpn-clients')
META = ROOT / '.managed'
CLI = '/root/vpn-manager.sh'
SECRET_FILE = pathlib.Path(os.environ.get('RJJV_PASSWORD_FILE', '/root/.vpn-web-password'))
PORT = 8765
NAME = re.compile(r'^[A-Za-z][A-Za-z0-9_-]{0,31}$')
CSRF = secrets.token_urlsafe(32)
# RJJV_LOGIN_PATCH_V1
SESSION_KEY = secrets.token_bytes(32)
FAILED = {}



def secret():
    return SECRET_FILE.read_text().strip()


def managed():
    result = []
    for path in sorted(META.glob('*.pub')) if META.is_dir() else []:
        name = path.stem
        if not NAME.fullmatch(name):
            continue
        try:
            ip = (META / (name + '.ip')).read_text().strip()
            ipaddress.ip_address(ip)
            result.append((name, ip))
        except (OSError, ValueError):
            continue
    return result


def run_cli(*args, input_text=None):
    return subprocess.run(['bash', CLI, *args], input=input_text,
                          text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          timeout=25, check=False)


STYLE = '''<style>
:root{font-family:system-ui,-apple-system,Segoe UI,sans-serif;color-scheme:dark;background:#0a101b;color:#e7edf8}body{max-width:960px;padding:28px 18px;margin:auto}
h1{font-size:29px;letter-spacing:-.6px;margin-bottom:7px}.muted{color:#92a0b7}.lead{margin-bottom:28px}
.panel{background:#121e30;border:1px solid #2b3b54;border-radius:16px;padding:22px;margin:18px 0}h2{font-size:19px;margin:0 0 18px}
input{box-sizing:border-box;background:#0a1322;border:1px solid #445675;border-radius:9px;color:white;padding:12px;font-size:16px;width:100%;max-width:390px}
button,.link{border:0;border-radius:9px;background:#377bfa;color:white;font-weight:650;padding:11px 15px;cursor:pointer;font-size:14px;display:inline-block;text-decoration:none}
button.danger{background:#7e3140}button.secondary,.link.secondary{background:#2a3a52}
.inline{display:flex;gap:12px;align-items:center;flex-wrap:wrap}table{width:100%;border-collapse:collapse}td,th{text-align:left;border-bottom:1px solid #26364d;padding:12px 8px}
.actions{display:flex;gap:8px;flex-wrap:wrap}.success{border-left:4px solid #38bd90}.error{border-left:4px solid #fd6475}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#091424;padding:14px;border-radius:8px;max-height:280px;overflow:auto}
.qr{background:white;padding:14px;border-radius:12px;max-width:290px;width:100%;box-sizing:border-box}small{color:#91a0b5}
@media(max-width:560px){td,th{padding:9px 4px;font-size:13px}.panel{padding:14px}.actions{gap:4px}}

body{min-height:100vh;background:linear-gradient(115deg,rgba(3,8,17,.92),rgba(8,15,28,.79)),url('/brand') center/cover fixed no-repeat}
.login-wrap{min-height:85vh;display:grid;place-items:center}
.login-box{width:min(420px,100%);padding:34px;border-radius:22px;background:rgba(11,20,34,.88);border:1px solid #45516b;box-shadow:0 20px 75px #0008;backdrop-filter:blur(14px)}
.login-box h1{font-size:48px;margin:0 0 8px}.login-box p{color:#a8b5c9}
.login-box input{max-width:none;margin:7px 0 17px}
.login-box button{width:100%;font-size:16px;margin-top:10px}
.brand-title{font-size:28px;font-weight:750;letter-spacing:-.8px}
</style>'''


def esc(v):
    return html.escape(str(v), quote=True)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        super().log_message(fmt, *args)

    def send_page(self, body, status=200, content_type='text/html; charset=utf-8'):
        data = body.encode('utf-8') if isinstance(body, str) else body
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store, private')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def fail(self, msg, code=400):
        self.page(f'<section class="panel error">{esc(msg)}</section>', code)

    def valid_host(self):
        hostname = self.headers.get('Host', '').split(':')[0].lower()
        if hostname not in ('localhost', '127.0.0.1', '10.99.0.1'):
            self.send_page('Invalid Host', 403, 'text/plain; charset=utf-8')
            return False
        return True

    def authorized(self):
        try:
            cookie = SimpleCookie()
            cookie.load(self.headers.get('Cookie', ''))
            raw = cookie['rjjvpn'].value
            expire_s, token = raw.split('.', 1)
            expire = int(expire_s)
            if expire < time.time() or expire > time.time() + 8 * 3600 + 60:
                return False
            expected = hmac.new(SESSION_KEY, expire_s.encode(), hashlib.sha256).hexdigest()
            return hmac.compare_digest(token, expected)
        except (KeyError, ValueError, TypeError):
            return False

    def login_page(self, error=''):
        message = f'<p style="color:#ff8790">{esc(error)}</p>' if error else ''
        body = f'''<!doctype html><html lang="ru"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>Вход — rjjVPN</title>{STYLE}</head><body><main class="login-wrap">
        <section class="login-box"><h1>rjjVPN</h1>
        <p>Панель управления VPN · Доступ администратора</p>{message}
        <form method="post" action="/login">
        <input type="hidden" name="csrf" value="{CSRF}">
        <label>Логин</label><input name="username" value="admin" required autocomplete="username">
        <label>Пароль</label><input name="password" type="password" required autocomplete="current-password">
        <button type="submit">Войти в rjjVPN</button></form>
        <p><small>Доступ только через защищённый VPN</small></p></section></main></body></html>'''
        self.send_page(body)

    def guard(self):
        if not self.valid_host():
            return False
        if not self.authorized():
            self.send_response(303)
            self.send_header('Location', '/login')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return False
        return True

    def login_post(self):
        origin = self.headers.get('Origin', '')
        if origin not in ('http://10.99.0.1:8765', 'http://localhost:8765', 'http://127.0.0.1:8765'):
            return self.fail('Недопустимый источник запроса', 403)
        if self.headers.get('Content-Type','').split(';',1)[0] != 'application/x-www-form-urlencoded':
            return self.fail('Неверный тип данных', 415)
        try:
            size = int(self.headers.get('Content-Length','-1'))
            if not 0 <= size <= 2048: return self.fail('Неверный размер',413)
            form = parse_qs(self.rfile.read(size).decode('utf-8'), keep_blank_values=True)
        except (ValueError, UnicodeDecodeError):
            return self.fail('Неверные данные',400)
        if not hmac.compare_digest(form.get('csrf',[''])[0], CSRF):
            return self.fail('Неверный CSRF',403)
        source = self.client_address[0]
        now = time.time()
        hits = [t for t in FAILED.get(source,[]) if now-t<900]
        if len(hits)>=5:
            FAILED[source]=hits
            return self.login_page('Слишком много попыток. Повторите позднее.')
        good_user = hmac.compare_digest(form.get('username',[''])[0], 'admin')
        good_password = hmac.compare_digest(form.get('password',[''])[0], secret())
        if not (good_user and good_password):
            hits.append(now)
            FAILED[source]=hits
            time.sleep(1)
            return self.login_page('Неверный логин или пароль')
        FAILED.pop(source,None)
        expiry=str(int(now+8*3600))
        signature=hmac.new(SESSION_KEY,expiry.encode(),hashlib.sha256).hexdigest()
        self.send_response(303)
        self.send_header('Location','/')
        self.send_header('Set-Cookie',f'rjjvpn={expiry}.{signature}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800')
        self.send_header('Cache-Control','no-store')
        self.send_header('Content-Length','0')
        self.end_headers()

    def page(self, section='', status=200):
        users = managed()
        rows = []
        for name, ip in users:
            safe = esc(name)
            rows.append(f'''<tr><td><strong>{safe}</strong></td><td>{esc(ip)}</td>
            <td><div class="actions"><a class="link secondary" href="/qr?name={quote(name)}">QR</a>
            <a class="link secondary" href="/config?name={quote(name)}">.conf</a>
            <form method="post" action="/remove" onsubmit="return confirm('Удалить клиента?')">
            <input type="hidden" name="csrf" value="{CSRF}"><input type="hidden" name="name" value="{safe}">
            <button class="danger" type="submit">Удалить</button></form></div></td></tr>''')
        table = ''.join(rows) if rows else '<tr><td colspan="3" class="muted">Новых управляемых клиентов пока нет. Старые клиенты продолжат работать.</td></tr>'
        body = f'''<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>rjjVPN — управление</title>{STYLE}</head><body><h1>🛡️ rjjVPN</h1>
        <p class="muted lead">Российский VPS · awg0 → awg1 (Финляндия) · Приватная панель через VPN</p>
        {section}
        <section class="panel"><h2>Создать пользователя</h2>
        <form method="post" action="/create" class="inline"><input type="hidden" name="csrf" value="{CSRF}">
        <input name="name" required pattern="[A-Za-z][A-Za-z0-9_-]{{0,31}}" placeholder="Например, elizaveta" maxlength="32" autocomplete="off">
        <button type="submit">Создать + QR</button></form>
        <p><small>Латинские буквы, цифры, дефис, подчёркивание. Каждый клиент получает собственный ключ и IP.</small></p></section>
        <section class="panel"><h2>Пользователи ({len(users)})</h2><table>
        <thead><tr><th>Имя</th><th>IP</th><th>Действия</th></tr></thead><tbody>{table}</tbody></table></section>
        <p class="muted">Доступ только через VPN. QR и файлы конфигурации содержат приватные ключи.</p>
        </body></html>'''
        self.send_page(body, status)

    def do_GET(self):
        if not self.valid_host(): return
        url = urlsplit(self.path).path
        if url == '/brand':
            return self.send_page(BRAND.read_bytes(), content_type='image/webp')
        if url == '/login':
            if self.authorized():
                self.send_response(303)
                self.send_header('Location','/')
                self.send_header('Content-Length','0')
                self.end_headers()
                return
            return self.login_page()
        if not self.guard(): return
        parsed = urlsplit(self.path)
        if parsed.path == '/':
            return self.page()
        if parsed.path not in ('/qr', '/config'):
            return self.fail('Не найдено', 404)
        name = parse_qs(parsed.query).get('name', [''])[0]
        if not NAME.fullmatch(name) or name not in dict(managed()):
            return self.fail('Неизвестный пользователь', 404)
        if parsed.path == '/qr':
            qr_file = ROOT / (name + '.png')
            if not qr_file.is_file():
                return self.fail('QR не создан', 404)
            data = qr_file.read_bytes()
            return self.send_page(data, content_type='image/png')
        path = ROOT / (name + '.conf')
        if not path.is_file():
            return self.fail('Нет конфигурации', 404)
        data = path.read_bytes()
        self.send_response(200)
        self.send_header('Content-Type', 'application/octet-stream')
        self.send_header('Content-Disposition', f'attachment; filename="{name}.conf"')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if not self.valid_host(): return
        if urlsplit(self.path).path == '/login':
            return self.login_post()
        if not self.guard(): return
        origin = self.headers.get('Origin', '')
        if origin not in (f'http://localhost:{PORT}', f'http://127.0.0.1:{PORT}', f'http://10.99.0.1:{PORT}'):
            return self.fail('Недопустимый источник запроса', 403)
        if self.headers.get('Content-Type', '').split(';', 1)[0] != 'application/x-www-form-urlencoded':
            return self.fail('Неверный тип данных', 415)
        try:
            size = int(self.headers.get('Content-Length', '-1'))
        except ValueError:
            return self.fail('Неверная длина')
        if not (0 <= size <= 2048):
            return self.fail('Размер запроса недопустим', 413)
        form = parse_qs(self.rfile.read(size).decode('utf-8'), keep_blank_values=True)
        if not hmac.compare_digest(form.get('csrf', [''])[0], CSRF):
            return self.fail('Неверный CSRF-токен', 403)
        name = form.get('name', [''])[0]
        if not NAME.fullmatch(name):
            return self.fail('Имя должно начинаться с латинской буквы и содержать только буквы, цифры, _ и -')
        path = urlsplit(self.path).path
        if path == '/create':
            result = run_cli('create', name)
            if result.returncode != 0:
                # May include an unexpected error; no secrets printed in errors from CLI by design.
                return self.page(f'<section class="panel error"><strong>Не удалось создать {esc(name)}</strong><pre>{esc(result.stdout[-2500:])}</pre></section>', 422)
            return self.page(f'<section class="panel success"><strong>Создан клиент {esc(name)}</strong><p>Отсканируй QR в AmneziaWG или скачай конфигурацию.</p><img class="qr" alt="QR конфигурации" src="/qr?name={quote(name)}"><p><a class="link" href="/config?name={quote(name)}">Скачать .conf</a></p></section>')
        if path == '/remove':
            if name not in dict(managed()):
                return self.fail('Нет такого управляемого клиента', 404)
            result = run_cli('remove', name, input_text='YES\n')
            if result.returncode != 0:
                return self.page(f'<section class="panel error"><strong>Не удалось удалить</strong><pre>{esc(result.stdout[-2500:])}</pre></section>', 422)
            return self.page(f'<section class="panel success">Пользователь {esc(name)} удалён, ключ отозван.</section>')
        return self.fail('Неизвестное действие', 404)


if __name__ == '__main__':
    if os.geteuid() != 0:
        raise SystemExit('Нужно запустить от root')
    if not SECRET_FILE.is_file():
        raise SystemExit('Нет файла пароля /root/.vpn-web-password')
    if not pathlib.Path(CLI).is_file():
        raise SystemExit('Нет /root/vpn-manager.sh')
    print(f'Listening on http://10.99.0.1:{PORT}', flush=True)
    ThreadingHTTPServer(('10.99.0.1', PORT), Handler).serve_forever()
