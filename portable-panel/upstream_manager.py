"""Opt-in adapter for bivlked's AWG manager; no installation side effects."""
import ipaddress
import json
import os
import pathlib
import re
import stat
import subprocess


class CreateError(RuntimeError):
    pass


def read_profile(path):
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
            raise CreateError('Небезопасный файл профиля')
        if hasattr(os, 'geteuid') and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise CreateError('Небезопасные права профиля')
        with os.fdopen(fd, 'r', encoding='utf-8') as stream:
            fd = -1
            return stream.read()
    finally:
        if fd != -1: os.close(fd)


def profile_identity(text, subnet):
    section = ''
    fields = {}
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith('['): section = line.lower()
        elif section == '[interface]' and '=' in line:
            key, _, value = line.partition('=')
            key = key.strip().lower()
            if key in ('privatekey', 'address'):
                if key in fields: raise ValueError('duplicate profile field')
                fields[key] = value.strip()
    private = fields['privatekey']
    addresses = [ipaddress.ip_interface(item.strip()) for item in fields['address'].split(',')]
    candidates = [item for item in addresses if item.version == 4 and item.network.prefixlen == 32 and item.ip in subnet]
    if not private or len(candidates) != 1: raise ValueError('invalid client address')
    address = candidates[0].ip
    if address in (subnet.network_address, subnet.broadcast_address): raise ValueError('reserved client address')
    return private, str(address)


class UpstreamManager:
    def __init__(self, client_dir, subnet, server_ip, command_path='/root/awg/manage_amneziawg.sh'):
        self.client_dir = pathlib.Path(client_dir)
        self.subnet = ipaddress.IPv4Network(subnet, strict=True)
        self.server_ip = ipaddress.IPv4Address(server_ip)
        self.command_path = pathlib.Path(command_path)
        if self.subnet.prefixlen != 24 or self.server_ip not in self.subnet:
            raise ValueError('unsupported VPN network')

    def create(self, name):
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,31}', name):
            raise ValueError('Имя: латиница, цифры, _ и -, до 32 символов')
        path = self.client_dir / (name + '.conf')
        if path.exists() or path.is_symlink(): raise CreateError('Профиль с таким именем уже существует')
        environment = dict(os.environ)
        environment.pop('AWG_SKIP_APPLY', None)
        environment.pop('AWG_APPLY_MODE', None)
        try:
            result = subprocess.run(['bash', str(self.command_path), 'add', name, '--json', '--apply-mode=syncconf'],
                                    capture_output=True, text=True, timeout=120, check=False, env=environment)
            data = json.loads(result.stdout)
            if not isinstance(data, dict) or result.returncode != 0 or data.get('ok') is not True or data.get('applied') is not True or data.get('added') != 1:
                raise CreateError('Создание не подтверждено; проверьте состояние перед повтором')
            private, address = profile_identity(read_profile(path), self.subnet)
            if ipaddress.IPv4Address(address) == self.server_ip: raise ValueError('server address')
            public = subprocess.run(['awg', 'pubkey'], input=private+'\n', text=True, capture_output=True, timeout=5, check=True).stdout.strip()
            live = subprocess.run(['awg', 'show', 'awg0', 'allowed-ips'], text=True, capture_output=True, timeout=5, check=True).stdout
            matches = [line.split(None, 1)[1].strip() for line in live.splitlines() if len(line.split(None, 1)) == 2 and line.split(None, 1)[0] == public]
            if len(matches) != 1 or matches[0] != address+'/32': raise ValueError('peer state mismatch')
            return {'id': name, 'address': address}
        except CreateError:
            raise
        except (OSError, ValueError, KeyError, json.JSONDecodeError, subprocess.SubprocessError):
            raise CreateError('Создание не подтверждено; проверьте состояние перед повтором') from None
