"""Experimental private dashboard installation for a newly created cascade.

No passwords are placed in
shell scripts, command-line arguments, unit files, logs, or local state.
"""
import ipaddress
import pathlib
import shlex

BASE=pathlib.Path(__file__).resolve().parent
SOURCE=BASE/'portable-panel'
ROOT='/root/rjjvpn-dashboard'
APP=ROOT+'/app'
FILES=('device_limits.py','dashboard.py','dashboard.html','dashboard.js','manager_bridge.py','staff_store.py',
       'mfa_store.py','totp.py','vpn-web.py','upstream_manager.py','fi_metrics.py','rjjvpn-bg.webp','logo.png')


def panel_settings(address):
    interface=ipaddress.IPv4Interface(address)
    allowed=any(interface.ip in ipaddress.IPv4Network(cidr) for cidr in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
    if not allowed or interface.network.prefixlen!=24 or interface.ip in (interface.network.network_address,interface.network.broadcast_address):
        raise ValueError('Панель поддерживает частную IPv4-подсеть /24')
    return str(interface.ip),str(interface.network)


def render_unit(address, enable_create=False, metrics_host=None, metrics_port=22):
    ip,network=panel_settings(address)
    metrics_host = str(ipaddress.IPv4Address(metrics_host or '127.0.0.1'))
    metrics_port = int(metrics_port)
    if not 1 <= metrics_port <= 65535: raise ValueError('Некорректный SSH-порт мониторинга')
    return f'''[Unit]
Description=rjjVPN private dashboard
After=network-online.target awg-quick@awg0.service
Wants=network-online.target
Requires=awg-quick@awg0.service

[Service]
Type=simple
User=root
WorkingDirectory={APP}
Environment=RJJV_VPN_IP={ip}
Environment=RJJV_VPN_CIDR={network}
Environment=RJJV_BIND={ip}
Environment=RJJV_PORT=8765
Environment=RJJV_DB={ROOT}/dashboard.sqlite3
Environment=RJJV_CLIENT_DIR=/root/awg
Environment=RJJV_PASSWORD_FILE={ROOT}/bootstrap-password
Environment=RJJV_ENABLE_CREATE={int(enable_create)}
Environment=RJJV_METRICS_HOST={metrics_host}
Environment=RJJV_METRICS_PORT={metrics_port}
ExecStart=/usr/bin/python3 {APP}/dashboard.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths={ROOT} /root/awg /etc/amnezia/amneziawg

[Install]
WantedBy=multi-user.target
'''


def install_panel(remote, address, password, enable_create=False, metrics_host=None, metrics_port=22):
    """Install only into a completely unused destination; never overwrite."""
    ip,_=panel_settings(address)
    if len(password)<12 or len(password)>256 or password!=password.strip() or '\n' in password or '\r' in password:
        raise ValueError('Пароль панели: от 12 до 256 символов, без пробелов по краям и перевода строки')
    unit=render_unit(address, enable_create, metrics_host, metrics_port)
    # A collision stops before uploading any files or credentials.
    remote.shell(f'''test ! -e {ROOT}
test ! -e /etc/systemd/system/rjjvpn-dashboard.service
test -d /root/awg
command -v awg >/dev/null
if [ {int(enable_create)} = 1 ]; then
  command -v awg-quick >/dev/null
  test -r /root/awg/manage_amneziawg.sh
  test -r /etc/amnezia/amneziawg/awg0.conf
fi
command -v qrencode >/dev/null
ip -4 -o addr show dev awg0 | grep -Fq {shlex.quote('inet '+ip+'/24 ')}
! ss -H -lnt 'sport = :8765' | grep -q .
install -d -m 700 {APP}
''')
    for name in FILES:
        remote.upload((SOURCE/name).read_bytes(),APP+'/'+name,0o600)
    remote.upload(unit.encode('utf-8'),'/etc/systemd/system/rjjvpn-dashboard.service',0o644)
    # The script reads the bootstrap password locally on the VPS. It emits only
    # a generic status; the password never appears in the script or arguments.
    check='''import http.cookiejar, pathlib, re, time, urllib.error, urllib.parse, urllib.request
ip=__IP__
origin='http://'+ip+':8765'
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
deadline=time.monotonic()+20
while True:
 try:
  page=opener.open(origin+'/login',timeout=3).read().decode('utf-8')
  break
 except (OSError,urllib.error.URLError):
  if time.monotonic()>=deadline:raise SystemExit('Панель не запустилась')
  time.sleep(.5)
match=re.search(r'name="csrf" value="([^"]+)"',page)
if not match:raise SystemExit('Не удалось проверить форму входа')
password=pathlib.Path('/root/rjjvpn-dashboard/bootstrap-password').read_text(encoding='utf-8').strip()
body=urllib.parse.urlencode({'username':'admin','password':password,'csrf':match.group(1)}).encode()
req=urllib.request.Request(origin+'/login',data=body,headers={'Origin':origin,'Content-Type':'application/x-www-form-urlencoded'})
response=opener.open(req,timeout=5)
if response.url.rstrip('/')!=origin or response.status!=200:raise SystemExit('Не удалось подтвердить вход')
if __MANAGE__:
 import json
 status=json.load(opener.open(origin+'/api/manager/status',timeout=5))
 if not status.get('enabled') or not status.get('can_delete'):raise SystemExit('Управление клиентами недоступно')
 snapshot=json.load(opener.open(origin+'/api/status',timeout=10))
 if not any(user.get('manageable') and user.get('config_available') for user in snapshot['users']):
  raise SystemExit('Панель не смогла сверить клиентские профили с awg0')
print('Panel login verified')
'''.replace('__IP__',repr(ip)).replace('__MANAGE__',repr(bool(enable_create)))
    try:
        remote.upload(password.encode('utf-8'),ROOT+'/bootstrap-password',0o600)
        remote.shell('systemctl daemon-reload\nsystemctl enable --now rjjvpn-dashboard.service\npython3 - <<\'PY\'\n'+check+'\nPY',timeout=60)
    finally:
        try:
            code,_,_=remote.shell('rm -f -- '+shlex.quote(ROOT+'/bootstrap-password'),check=False)
            if code: raise RuntimeError('bootstrap cleanup failed')
        except Exception:
            raise RuntimeError('Не удалось удалить временный файл пароля панели на VPS') from None
    return 'http://'+ip+':8765'
