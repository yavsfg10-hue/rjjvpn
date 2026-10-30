"""Provision a least-privilege, tunnel-only metrics SSH connection on fresh VPSs."""
import ipaddress
import re
import shlex
from pathlib import Path

ROOT = '/root/rjjvpn-dashboard/metrics'
SCRIPT = '/usr/local/libexec/rjjvpn-fi-metrics.py'
SOURCE = Path(__file__).resolve().parent / 'portable-panel' / 'fi_metrics_reader.py'

def install_monitoring(entry, exit_server, entry_ip, exit_ip):
    entry_ip = str(ipaddress.IPv4Address(entry_ip))
    exit_ip = str(ipaddress.IPv4Address(exit_ip))
    if not ipaddress.IPv4Address(entry_ip).is_private or not ipaddress.IPv4Address(exit_ip).is_private:
        raise ValueError('Адреса мониторинга должны находиться в частном VPN-туннеле')
    port = int(exit_server.port)
    if not 1 <= port <= 65535:
        raise ValueError('Некорректный SSH-порт мониторинга')
    key = exit_server.client.get_transport().get_remote_server_key()
    known_host = exit_ip if port == 22 else f'[{exit_ip}]:{port}'
    host_key = f'{known_host} {key.get_name()} {key.get_base64()}\n'
    if key.get_name() not in ('ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'):
        raise ValueError('Неподдерживаемый SSH host key')
    exit_server.shell('! getent passwd rjjmetrics >/dev/null\ntest ! -e /home/rjjmetrics\ntest ! -e ' + SCRIPT)
    entry.shell(f'test ! -e {ROOT}\ninstall -d -m 700 {ROOT}\nssh-keygen -q -t ed25519 -N "" -f {ROOT}/fi_metrics_key')
    public_key = entry.read(ROOT + '/fi_metrics_key.pub').decode('ascii').strip()
    if not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/=]+(?: [^\r\n]*)?', public_key):
        raise ValueError('Неправильный формат ключа мониторинга')
    entry.upload(host_key.encode('ascii'), ROOT + '/fi_known_hosts', 0o600)
    exit_server.upload(SOURCE.read_bytes(), SCRIPT, 0o755)
    authorized = f'restrict,from="{entry_ip}",command="/usr/bin/python3 {SCRIPT}" {public_key}\n'
    exit_server.shell('password_hash=$(openssl passwd -6 "$(openssl rand -base64 48)")\n'
                      'useradd -m -s /bin/sh -p "$password_hash" rjjmetrics\n'
                      'install -d -o rjjmetrics -g rjjmetrics -m 700 /home/rjjmetrics/.ssh')
    exit_server.upload(authorized.encode('ascii'), '/home/rjjmetrics/.ssh/authorized_keys', 0o600)
    exit_server.shell('chown rjjmetrics:rjjmetrics /home/rjjmetrics/.ssh/authorized_keys\n'
                      f'if command -v ufw >/dev/null && ufw status | grep -q \"^Status: active\"; then '
                      f'ufw allow in on awg0 from {entry_ip} to {exit_ip} port {port} proto tcp >/dev/null; fi')
    entry.shell(f'ssh -F /dev/null -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes '
                f'-o IdentitiesOnly=yes -o UserKnownHostsFile={ROOT}/fi_known_hosts '
                f'-p {port} -i {ROOT}/fi_metrics_key {shlex.quote("rjjmetrics@" + exit_ip)} '
                "| python3 -c 'import json,sys; d=json.load(sys.stdin); assert d[\"memory_total\"]>0 and d[\"disk_total\"]>0'", timeout=20)
