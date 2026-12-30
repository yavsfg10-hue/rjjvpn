#!/usr/bin/env python3
"""Interactive two-VPS cascade provisioner. Passwords stay in process memory."""
import argparse
import base64
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time
import uuid

from config import choose_subnet, parse_config, render_asset, tunnel_config
from remote import Remote, RemoteError
from panel_installer import install_panel
from monitoring_installer import install_monitoring

BASE = Path(__file__).resolve().parent
ASSETS = BASE / 'assets'
RDIR = '/root/cascade-setup'
VERSION = '6.1.1'

def private_directory(path):
    path.mkdir(parents=True, exist_ok=True)
    if os.name == 'nt':
        identity = subprocess.check_output(['whoami'], text=True).strip()
        result = subprocess.run(['icacls', str(path), '/inheritance:r', '/grant:r',
                                 identity + ':(OI)(CI)F', '*S-1-5-18:(OI)(CI)F'],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode:
            raise RuntimeError('Не удалось ограничить доступ к папке результатов Windows ACL')
    else:
        path.chmod(0o700)

def save_secret(path, data):
    # Do not overwrite a user-provided file or follow a symlink.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)

def asset(name):
    manifest = json.loads((ASSETS / 'sha256.json').read_text())
    data = (ASSETS / name).read_bytes()
    if hashlib.sha256(data).hexdigest() != manifest.get(name):
        raise RuntimeError('Проверка целостности не прошла: ' + name)
    return data.decode('utf-8')

def ask_host(role, saved=None):
    saved = saved or {}
    print('\n' + role)
    host = saved.get('host') or input('Публичный IPv4 VPS: ').strip()
    if not ipaddress.IPv4Address(host).is_global:
        raise ValueError('Нужен публичный IPv4, а не адрес LAN/CGNAT')
    port = int(saved.get('port') or input('SSH-порт [22]: ').strip() or '22')
    if not 1 <= port <= 65535:
        raise ValueError('Некорректный SSH-порт')
    username = saved.get('username') or input('Логин [root]: ').strip() or 'root'
    if not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_.-]{0,63}', username):
        raise ValueError('Некорректный SSH-логин')
    password = getpass.getpass('Пароль SSH (для не-root также пароль sudo): ')
    if not password:
        raise ValueError('Пустой пароль не поддерживается этой версией мастера')
    return {'host': host, 'port': port, 'username': username}, password

def install_worker(remote):
    for name in ('worker.py', 'config.py'):
        remote.upload((BASE / name).read_bytes(), RDIR + '/' + name)

def native(inv):
    return next((i for i in inv['installations'] if i['kind'] == 'native'), None)

def select_exit(inv):
    options = inv['installations']
    if len(options) <= 1:
        return options[0] if options else None
    print('На выходе несколько установок Amnezia:')
    for n, item in enumerate(options, 1):
        print(f" {n}. {item['kind']} {item.get('container') or 'awg0'}; AWG {item['generation']}; UDP {item['port']}")
    index = int(input('Какую использовать: ')) - 1
    if index not in range(len(options)):
        raise ValueError('Неверный выбор установки')
    return options[index]

def validate_inventory(inv, host, role):
    if inv['os'] != 'ubuntu' or inv['version'] != '24.04' or inv['arch'] != 'x86_64':
        raise ValueError(role + ': первая версия поддерживает Ubuntu 24.04 x86_64')
    if inv['public_ip'] != host or not inv['public_on_interface']:
        raise ValueError(role + ': публичный IPv4 должен находиться непосредственно на интерфейсе VPS')
    major, minor = map(int, inv['kernel'].split('.')[:2])
    if (major, minor) < (6, 8):
        raise ValueError(role + ': требуется ядро Ubuntu 6.8 или новее')

def choose_port(inv):
    return next(p for p in range(39743, 39943) if p not in inv['used_ports'])

def state_write(path, state):
    # State contains IPs, usernames and selected topology, never passwords or keys.
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding='utf-8')
    tmp.replace(path)

def detached(remote, name, script):
    script_path = RDIR + '/' + name + '.sh'
    status_path = RDIR + '/' + name + '.status'
    lock_path = RDIR + '/' + name + '.lock'
    log_path = RDIR + '/' + name + '.log'
    # A per-job flock excludes a second installer while resuming after disconnect.
    wrapped = '#!/bin/bash\numask 077\n' + f'exec 9>{shlex.quote(lock_path)}\nflock -n 9 || exit 75\n' + \
              'set +e\n( set -e\n' + script + '\n)\nrc=$?\nprintf "%s\\n" "$rc" > ' + shlex.quote(status_path) + '\nexit "$rc"\n'
    remote.upload(wrapped.encode(), script_path, 0o700)
    remote.shell(f'if flock -n {shlex.quote(lock_path)} true; then\n'
                 f' rm -f {shlex.quote(status_path)}\n'
                 f' nohup bash {shlex.quote(script_path)} >> {shlex.quote(log_path)} 2>&1 </dev/null &\n'
                 'fi')
    return status_path

def install_awg(remote, inv, address, port, protocol, reuse=False):
    if reuse:
        return
    remote.upload(asset('install_amneziawg.sh').encode(), RDIR + '/upstream-install.sh', 0o700)
    # --no-tweaks preserves existing UFW/Fail2Ban policy and avoids package cleanup.
    # Kernel/package updates, module installation and reboots still happen.
    args = ['bash', RDIR + '/upstream-install.sh', '--yes', '--keep-packages', '--no-tweaks',
            '--disallow-ipv6', '--route-all', '--protocol=' + protocol,
            '--subnet=' + address, '--port=' + str(port), '--ssh-port=' + str(remote.port)]
    install_command = shlex.join(args)
    deadline = time.monotonic() + 3600
    rounds = 0
    while time.monotonic() < deadline:
        rounds += 1
        if rounds > 6:
            raise RemoteError('Слишком много циклов установки; проверьте /root/cascade-setup/install.log')
        before = remote.shell('cat /proc/sys/kernel/random/boot_id')[1].strip()
        status = detached(remote, 'install', install_command)
        zero_since = None
        boot_changed = False
        while time.monotonic() < deadline:
            time.sleep(5)
            try:
                _, result, _ = remote.shell(
                    'cat /proc/sys/kernel/random/boot_id\n'
                    f'if [ -f {status} ]; then cat {status}; else echo RUNNING; fi\n'
                    "if tail -n 80 /root/cascade-setup/install.log 2>/dev/null | grep -q 'Инициирована перезагрузка'; then echo REBOOT_REQUESTED; fi\n"
                    "if grep -q 'УСПЕШНО ЗАВЕРШЕНА' /root/awg/install_amneziawg.log 2>/dev/null "
                    '&& systemctl is-active --quiet awg-quick@awg0; then echo COMPLETE; fi', timeout=30)
                lines = result.splitlines()
                if 'COMPLETE' in lines:
                    print('  AmneziaWG установлена на', remote.host)
                    return
                if lines[0] != before:
                    boot_changed = True
                    break
                if len(lines) > 1 and lines[1] not in ('RUNNING', '0') and 'REBOOT_REQUESTED' not in lines:
                    raise RemoteError('Установка остановилась: /root/cascade-setup/install.log')
                # A reboot request may return before the machine actually disconnects.
                if len(lines) > 1 and (lines[1] == '0' or 'REBOOT_REQUESTED' in lines):
                    zero_since = zero_since or time.monotonic()
                    if time.monotonic() - zero_since > 90:
                        raise RemoteError('Установщик завершился, но перезагрузка не произошла; проверьте журнал')
            except (OSError, EOFError):
                print('  Ожидаю возвращения сервера после перезагрузки:', remote.host)
                remote.wait_reconnect()
            except Exception as exc:
                # Paramiko transport errors on shutdown are expected; auth/host-key failures are not.
                import paramiko
                if isinstance(exc, (paramiko.BadHostKeyException, paramiko.AuthenticationException, RemoteError)):
                    raise
                if isinstance(exc, paramiko.SSHException):
                    remote.wait_reconnect()
                else:
                    raise
        if boot_changed:
            print('  Сервер перезагрузился, продолжаю установку:', remote.host)
            continue
    raise RemoteError('Истёк час ожидания установки; используйте --resume после проверки консоли VPS')

def write_firewall(remote, port, network, is_entry=False):
    inter_tunnel = f'ufw route allow in on awg0 out on awg1 from {shlex.quote(network)} >/dev/null' if is_entry else ':'
    remote.shell(f'''apt-get install -y ipset curl >/root/cascade-setup/packages.log 2>&1
if command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
    ufw allow {port}/udp >/dev/null
    {inter_tunnel}
    wan=$(ip -4 route get 1.0.0.1 | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p' | head -1)
    ufw route allow in on awg0 out on "$wan" from {shlex.quote(network)} >/dev/null
fi
''')

def configure_exit_boot(remote, network):
    """On a clean exit VPS, keep AWG and its narrowly scoped NAT rule across reboot."""
    network = str(ipaddress.IPv4Network(network, strict=True))
    if not ipaddress.IPv4Network(network).is_private:
        raise ValueError('Подсеть выходного VPN должна быть частной')
    script = r'''#!/bin/sh
set -eu
wan=$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
case "$wan" in ''|*[!a-zA-Z0-9_.:-]*) echo 'Cannot determine exit interface' >&2; exit 1;; esac
iptables -w 10 -t nat -C POSTROUTING -s NETWORK_PLACEHOLDER -o "$wan" -j MASQUERADE 2>/dev/null || \
    iptables -w 10 -t nat -A POSTROUTING -s NETWORK_PLACEHOLDER -o "$wan" -j MASQUERADE
'''.replace('NETWORK_PLACEHOLDER', network)
    unit = '''[Unit]
Description=rjjVPN exit server NAT
Wants=network-online.target
After=network-online.target awg-quick@awg0.service
Requires=awg-quick@awg0.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/rjjvpn-exit-nat
[Install]
WantedBy=multi-user.target
'''
    remote.shell('test ! -e /usr/local/sbin/rjjvpn-exit-nat\ntest ! -e /etc/systemd/system/rjjvpn-exit-nat.service')
    remote.upload(script.encode(), '/usr/local/sbin/rjjvpn-exit-nat', 0o700)
    remote.upload(unit.encode(), '/etc/systemd/system/rjjvpn-exit-nat.service', 0o644)
    remote.shell('systemd-analyze verify /etc/systemd/system/rjjvpn-exit-nat.service\n'
                 'systemctl daemon-reload\n'
                 'systemctl enable awg-quick@awg0.service rjjvpn-exit-nat.service\n'
                 'systemctl start rjjvpn-exit-nat.service\n'
                 'systemctl is-active --quiet awg-quick@awg0.service\n'
                 'systemctl is-active --quiet rjjvpn-exit-nat.service', timeout=60)

def apply_routing(remote, address, endpoint, tunnel_source=None, tunnel_target=None):
    client_subnet = str(ipaddress.IPv4Interface(address).network)
    if not ipaddress.IPv4Network(client_subnet).is_private:
        raise ValueError('Подсеть клиентов должна быть частной')
    if (tunnel_source is None) != (tunnel_target is None):
        raise ValueError('Укажите оба адреса туннеля мониторинга')
    if tunnel_source is not None:
        source = str(ipaddress.IPv4Address(tunnel_source))
        target = str(ipaddress.IPv4Address(tunnel_target))
        if not ipaddress.IPv4Address(source).is_private or not ipaddress.IPv4Address(target).is_private:
            raise ValueError('Адреса туннеля должны быть частными')
    routing = render_asset(asset('awg-routing.sh'), address, endpoint)
    remote.shell('test ! -e /root/awg/entry-boot-guard.py\n'
                 'test ! -e /etc/systemd/system/rjjvpn-entry-boot-guard.service\n'
                 'test ! -e /etc/systemd/system/awg-quick@awg0.service.d/10-rjjvpn-boot-guard.conf')
    remote.upload(asset('entry-boot-guard.py').encode(), '/root/awg/entry-boot-guard.py', 0o700)
    guard_unit = f'''[Unit]
Description=rjjVPN fail-closed guard until routing is ready
Before=awg-quick@awg0.service
After=local-fs.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 /root/awg/entry-boot-guard.py ensure {client_subnet}
'''
    remote.upload(guard_unit.encode(), '/etc/systemd/system/rjjvpn-entry-boot-guard.service', 0o644)
    dropin = '[Unit]\nRequires=rjjvpn-entry-boot-guard.service\nAfter=rjjvpn-entry-boot-guard.service\n'
    remote.upload(dropin.encode(), '/etc/systemd/system/awg-quick@awg0.service.d/10-rjjvpn-boot-guard.conf', 0o644)
    # Policy routing needs loose reverse-path checks on the two VPN interfaces.
    # --no-tweaks intentionally does not apply the upstream global sysctl tuning.
    routing = routing.replace('set -euo pipefail',
        'set -euo pipefail\nsysctl -qw net.ipv4.conf.awg0.rp_filter=2 net.ipv4.conf.awg1.rp_filter=2', 1)
    if tunnel_source is not None:
        routing += f'''\n# A narrowly scoped route lets the panel reach SSH on the exit VPS inside awg1.
existing=$(ip -4 route show exact {target}/32)
expected="{target} dev awg1 scope link src {source}"
if [ -n "$existing" ] && [ "$existing" != "$expected" ]; then
    echo "ERROR: monitoring route already exists" >&2; exit 1
fi
ip -4 route replace {target}/32 dev awg1 src {source}
'''
    # Keep the boot guard until every routing and monitoring step succeeded.
    routing += '\npython3 /root/awg/entry-boot-guard.py release ' + shlex.quote(client_subnet) + '\n'
    remote.upload(routing.encode(), '/root/awg/awg-routing.sh', 0o700)
    unit = '''[Unit]
Description=AmneziaWG cascade routing
After=network-online.target awg-quick@awg0.service awg-quick@awg1.service
Requires=awg-quick@awg0.service awg-quick@awg1.service
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=300
ExecStart=/root/awg/awg-routing.sh
[Install]
WantedBy=multi-user.target
'''
    remote.upload(unit.encode(), '/etc/systemd/system/awg-routing.service', 0o644)
    remote.upload(asset('ru-refresh.py').encode(), '/root/awg/ru-refresh.py', 0o700)
    remote.upload(b'0 5 * * 1 root /usr/bin/python3 /root/awg/ru-refresh.py >>/root/awg/ru-refresh.log 2>&1\n', '/etc/cron.d/awg-routing-refresh', 0o644)
    remote.shell('bash -n /root/awg/awg-routing.sh\n'
                 'systemctl daemon-reload\n'
                 'systemd-analyze verify awg-quick@awg0.service awg-routing.service\n'
                 'systemctl enable awg-quick@awg0.service\n'
                 'systemctl enable --now awg-quick@awg1 awg-routing >/root/cascade-setup/routing.log 2>&1', timeout=180)
    # Client DNS is an ordinary external resolver; no DNS listener or interception.
    remote.shell("printf '\nexport CLIENT_DNS=%s\n' 1.1.1.1 >> /root/awg/awgsetup_cfg.init")

def verify(remote, address, endpoint):
    _, output, _ = remote.shell("systemctl is-active awg-quick@awg0 awg-quick@awg1 awg-routing\n"
                               "ip route get 1.1.1.1 mark 0x1\n"
                               "ipset list ru -terse | grep 'Number of entries'\n"
                               "ip -4 rule show\n", timeout=30)
    count = re.search(r'Number of entries:\s*(\d+)', output)
    drop = re.search(r'^\s*10001:\s+.*fwmark 0x1(?:/0x1)?\s+unreachable', output, re.MULTILINE)
    guard_still_active = re.search(r'^\s*9999:', output, re.MULTILINE)
    if output.splitlines()[:3] != ['active'] * 3 or 'dev awg1 table 100' not in output or not count or int(count.group(1)) < 1000 or not drop or guard_still_active:
        raise RemoteError('Проверка каскада не прошла; настройки оставлены для диагностики')
    return output

def main(argv=None):
    parser = argparse.ArgumentParser(description='Мастер каскада: входной сервер → выходной сервер по списку российских IPv4-сетей')
    parser.add_argument('--check', action='store_true', help='только диагностика и план, без установки VPN')
    parser.add_argument('--resume', type=Path, help='папка предыдущего запуска с state.json')
    parser.add_argument('--experimental-install', action='store_true', help='только для чистых тестовых VPS')
    parser.add_argument('--profile', default='my-device', help='имя первого клиентского профиля')
    args = parser.parse_args(argv)
    if args.resume:
        parser.error('Автоматическое продолжение пока не поддерживается: после прерывания нужна проверка вручную.')
    if not args.check and not args.experimental_install:
        parser.error('Для тестовой установки используйте bash start.sh; рабочие VPS применять нельзя.')
    if not args.check:
        print('ВНИМАНИЕ: тестовая версия, не проверенная на двух VPS. Только два чистых тестовых сервера!')
        if input('Для продолжения введите ТЕСТ: ').strip() != 'ТЕСТ':
            print('Установка отменена.')
            return 0
    if not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_-]{0,17}', args.profile):
        parser.error('Имя профиля: латиница, цифры, дефис, до 18 символов; мастер добавит уникальный суффикс')
    try:
        import paramiko  # noqa: F401
    except ImportError:
        parser.error('Установите зависимости: python -m pip install -r requirements.txt')
    for name in ('install_amneziawg.sh', 'awg-routing.sh', 'ru-refresh.py', 'entry-boot-guard.py'):
        asset(name)
    saved = json.loads((args.resume / 'state.json').read_text(encoding='utf-8')) if args.resume else {}
    run = args.resume or BASE / 'runs' / (time.strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:6])
    private_directory(run)
    run_id = saved.get('run_id', uuid.uuid4().hex[:12])
    print('Пароли вводятся скрыто, не сохраняются. Для не-root нужен sudo с тем же паролем.')
    print('Результаты и состояние:', run)
    entry_spec, entry_password = ask_host('ВХОДНОЙ СЕРВЕР', saved.get('entry'))
    exit_spec, exit_password = ask_host('ВЫХОДНОЙ СЕРВЕР', saved.get('exit'))
    if entry_spec['host'] == exit_spec['host']:
        raise ValueError('Нужны два разных VPS')
    known_hosts = BASE / 'known_hosts'
    entry = Remote(**entry_spec, password=entry_password, known_hosts=known_hosts)
    exit_remote = Remote(**exit_spec, password=exit_password, known_hosts=known_hosts)
    state = saved or dict(run_id=run_id, entry=entry_spec, exit=exit_spec, stage='inspection')
    state_write(run / 'state.json', state)
    try:
        inventories = []
        for remote, spec, label in ((entry, entry_spec, 'Вход'), (exit_remote, exit_spec, 'Выход')):
            remote.connect()
            remote.shell('test "$(id -u)" = 0\ncommand -v python3 >/dev/null')
            install_worker(remote)
            inv = remote.worker('inventory')
            validate_inventory(inv, spec['host'], label)
            inventories.append(inv)
            print(f"{label}: Ubuntu {inv['version']}, {inv['arch']}; найдено Amnezia: {len(inv['installations'])}")
            print('  Сервисы:', ', '.join(inv['services']) or 'нет известных веб/БД-сервисов')
            print('  Контейнеры:', ', '.join(inv['containers']) or 'нет')
        einv, xinv = inventories
        if not args.check:
            for inv, label in ((einv, 'Вход'), (xinv, 'Выход')):
                if inv['installations'] or inv['containers'] or inv['services'] or inv['existing_awg1'] or inv['routing_conflict'] or inv['managed_run'] or inv.get('occupied_paths'):
                    raise ValueError(label + ': обнаружены существующие VPN, службы, контейнеры или файлы; установка разрешена только на чистые тестовые VPS')
        existing_entry = native(einv)
        chosen_exit = saved.get('chosen_exit') or select_exit(xinv)
        owned_entry = einv.get('owner_run_id') == run_id
        if einv['existing_awg1'] and not owned_entry:
            raise ValueError('На входе уже есть awg1. Этот каскад не перезаписываем. Используйте отдельные чистые VPS.')
        if einv['routing_conflict'] and not owned_entry:
            raise ValueError('Таблица маршрутизации 100 или метка 0x1 уже используется; существующие правила не перезаписываем')
        if chosen_exit and chosen_exit['kind'] != 'native':
            raise ValueError('Мониторинг пока поддерживает только нативный AWG на выходном VPS')
        if existing_entry and not existing_entry['managed']:
            raise ValueError('Нативная Amnezia на входе не принадлежит поддерживаемому установщику; автоматическая переделка запрещена')
        protocol = (chosen_exit or existing_entry or {}).get('generation', '3.1')
        if existing_entry and existing_entry['generation'] != protocol:
            raise ValueError('Поколения существующих установок различаются; переустановка автоматически не выполняется')
        if existing_entry and not einv['ipv6_disabled']:
            raise ValueError('У существующего входа включён IPv6; нужен отдельный план, чтобы не нарушить IPv6-сервисы и не выпустить трафик мимо каскада')
        occupied = einv['networks'] + xinv['networks'] + [i['address'] for inv in inventories for i in inv['installations']]
        entry_address = saved.get('entry_address') or (existing_entry['address'] if existing_entry else choose_subnet(occupied,
                         ['172.16.17.0/24', '172.22.41.0/24', '10.61.17.0/24']))
        exit_address = saved.get('exit_address') or (chosen_exit['address'] if chosen_exit else choose_subnet(occupied + [entry_address],
                        ['172.16.61.0/24', '172.22.61.0/24', '10.61.61.0/24']))
        if ipaddress.ip_interface(entry_address).network.overlaps(ipaddress.ip_interface(exit_address).network):
            raise ValueError('Внутренние VPN-подсети пересекаются')
        entry_port = saved.get('entry_port') or (existing_entry['port'] if existing_entry else choose_port(einv))
        exit_port = saved.get('exit_port') or (chosen_exit['port'] if chosen_exit else choose_port(xinv))
        state.setdefault('entry_reuse', bool(existing_entry))
        state.setdefault('exit_reuse', bool(chosen_exit))
        state.update(chosen_exit=chosen_exit, entry_address=entry_address, exit_address=exit_address,
                     entry_port=entry_port, exit_port=exit_port, protocol=protocol)
        state_write(run / 'state.json', state)
        print('\nПЛАН:')
        print(f"  Вход {entry.host}:{entry_port}, подсеть {entry_address}, AWG {protocol}.")
        print(f"  Выход {exit_remote.host}:{exit_port}.")
        print('  Вход: ' + ('использовать нативную установку' if existing_entry else 'добавить отдельную нативную установку; существующие Docker-контейнеры сохраняются'))
        print('  Выход: ' + ('добавить отдельного клиента в ' + chosen_exit['kind'] if chosen_exit else 'установить AmneziaWG'))
        print('  Российские IPv4-сети → входной сервер; остальное → выходной сервер.')
        print('  DNS-перехват и сбор IP доменов не устанавливаются; для клиентов используется внешний DNS.')
        if not existing_entry or not chosen_exit:
            print('  Установка модулей обновляет пакеты, отключает IPv6 хоста и перезагружает затронутый VPS до двух раз.')
            print('  Работающие сайты могут прерваться при перезагрузке; IPv6-сервисы требуют отдельного плана.')
        print('  Клиентов существующей Amnezia не удаляем. Не меняйте её настройки параллельно с мастером.')
        if args.check:
            print('Проверка завершена. VPN/маршруты не менялись; загружены только файлы диагностики.')
            return 0
        if input('Для выполнения этого плана введите УСТАНОВИТЬ: ').strip() != 'УСТАНОВИТЬ':
            print('Установка отменена.')
            return 0
        panel_password = getpass.getpass('Придумайте пароль панели (не менее 12 символов): ')
        if panel_password != getpass.getpass('Повторите пароль панели: '):
            raise ValueError('Пароли панели не совпадают')
        if len(panel_password) < 12 or len(panel_password) > 256 or panel_password != panel_password.strip():
            raise ValueError('Пароль панели должен содержать от 12 до 256 символов')
        for remote in (entry, exit_remote):
            owner = json.dumps({'run_id': run_id, 'version': VERSION}).encode()
            remote.upload(owner, RDIR + '/owner.json')
        state['stage'] = 'installation'
        state_write(run / 'state.json', state)
        if not state['exit_reuse']:
            install_awg(exit_remote, xinv, exit_address, exit_port, protocol)
            chosen_exit = native(exit_remote.worker('inventory'))
            state['chosen_exit'] = chosen_exit
            state_write(run / 'state.json', state)
        install_awg(entry, einv, entry_address, entry_port, protocol, reuse=state['entry_reuse'])
        write_firewall(entry, entry_port, str(ipaddress.ip_interface(entry_address).network), is_entry=True)
        if chosen_exit['kind'] == 'native':
            write_firewall(exit_remote, exit_port, str(ipaddress.ip_interface(exit_address).network))
            configure_exit_boot(exit_remote, str(ipaddress.ip_interface(exit_address).network))
        state['stage'] = 'link'
        state_write(run / 'state.json', state)
        peer = exit_remote.worker('peer', kind=chosen_exit['kind'], container=chosen_exit.get('container'),
                                  endpoint=exit_remote.host, name='cascade-' + run_id)
        profile = tunnel_config(peer['profile'], exit_remote.host)
        entry.upload(profile.encode(), '/etc/amnezia/amneziawg/awg1.conf')
        entry.shell('systemctl start awg-quick@awg1\n'
                    'sysctl -qw net.ipv4.conf.awg0.rp_filter=2 net.ipv4.conf.awg1.rp_filter=2\n'
                    'ping -I awg1 -c 3 -W 3 1.1.1.1 >/root/cascade-setup/link.log 2>&1', timeout=30)
        state['stage'] = 'routing'
        state_write(run / 'state.json', state)
        tunnel_address = parse_config(profile)[0][1]['Address'].split(',')[0].strip()
        tunnel_source = str(ipaddress.ip_interface(tunnel_address).ip)
        tunnel_target = str(ipaddress.ip_interface(exit_address).ip)
        if ipaddress.IPv4Address(tunnel_source) not in ipaddress.ip_interface(exit_address).network or tunnel_source == tunnel_target:
            raise RemoteError('Адреса туннеля несовместимы; маршрутизация и мониторинг не применены')
        apply_routing(entry, entry_address, exit_remote.host, tunnel_source, tunnel_target)
        result = verify(entry, entry_address, exit_remote.host)
        (run / 'verification.txt').write_text(result, encoding='utf-8')
        # New unique name avoids overwriting an existing person's profile.
        client_name = state.get('client_name') or args.profile + '-' + run_id
        entry.shell(shlex.join(['bash', '/root/awg/manage_amneziawg.sh', 'add', client_name, '--json']) +
                    ' >/root/cascade-setup/client.log 2>&1', timeout=120)
        entry.shell(shlex.join(['bash', '/root/awg/manage_amneziawg.sh', 'modify', client_name,
                               'AllowedIPs', '0.0.0.0/0, ::/0', '--json']) +
                    ' >>/root/cascade-setup/client.log 2>&1', timeout=120)
        data = entry.read('/root/awg/' + client_name + '.conf')
        # Verify the generated DNS, never print the profile.
        if parse_config(data.decode())[0][1].get('DNS') != '1.1.1.1':
            raise RemoteError('Созданный профиль не содержит ожидаемый внешний DNS; импорт пока запрещён')
        destination = run / (client_name + '.conf')
        if not destination.exists():
            save_secret(destination, data)
        state.update(stage='panel', client_name=client_name)
        state_write(run / 'state.json', state)
        if chosen_exit['kind'] != 'native':
            raise RemoteError('Мониторинг пока поддерживает только нативный AWG на выходе')
        panel_url = install_panel(entry, entry_address, panel_password, enable_create=True, metrics_host=str(ipaddress.ip_interface(exit_address).ip), metrics_port=exit_remote.port)
        install_monitoring(entry, exit_remote, tunnel_source, tunnel_target)
        state.update(stage='complete', client_name=client_name)
        state_write(run / 'state.json', state)
        print('\nГОТОВО. Серверные проверки пройдены.')
        print('Профиль устройства:', destination)
        print('Панель внутри VPN:', panel_url)
        print('Импортируйте в приложение с поддержкой AWG ' + protocol + '.')
        print('Профиль использует внешний DNS 1.1.1.1 без перехвата DNS.')
        print('После подключения устройства проверьте оба маршрута по инструкции README.')
    finally:
        entry.close()
        exit_remote.close()

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print('\nПрервано. Удалённая установка может ещё работать; проверьте журналы и консоли. Автоматическое продолжение пока не поддерживается.')
        raise SystemExit(130)
    except Exception as exc:
        # Do not dump traceback/local variables: they may contain SSH passwords or VPN keys.
        if isinstance(exc, (ValueError, RemoteError)):
            print('ОШИБКА:', str(exc), file=sys.stderr)
        else:
            print('ОШИБКА:', type(exc).__name__, '— подробности SSH/сервера проверьте локально; секреты не выводятся.', file=sys.stderr)
        raise SystemExit(1)
