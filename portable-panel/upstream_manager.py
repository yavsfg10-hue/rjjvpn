"""Opt-in adapter for bivlked's AWG manager; no installation side effects."""
import ipaddress
import json
import os
import pathlib
import re
import stat
import tempfile
from contextlib import contextmanager
from staff_store import validate_key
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
        self.config = pathlib.Path('/etc/amnezia/amneziawg/awg0.conf')
        if self.subnet.prefixlen != 24 or self.server_ip not in self.subnet:
            raise ValueError('unsupported VPN network')

    def create(self, name):
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,31}', name):
            raise ValueError('Имя: латиница, цифры, _ и -, до 32 символов')
        path = self.client_dir / (name + '.conf')
        if path.exists() or path.is_symlink(): raise CreateError('Профиль с таким именем уже существует')
        try:
            self._cli('add', name, '--allowed-ips=0.0.0.0/0,::/0')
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

    def _cli(self, action, name, option):
        env = dict(os.environ)
        env.pop('AWG_SKIP_APPLY', None)
        env.pop('AWG_APPLY_MODE', None)
        result = subprocess.run(['bash', str(self.command_path), action, name, option,
                                 '--json', '--apply-mode=syncconf'],
                                capture_output=True, text=True, timeout=120, env=env)
        data = json.loads(result.stdout)
        count = 'added' if action == 'add' else 'removed'
        if (result.returncode or not isinstance(data, dict) or data.get('ok') is not True
                or data.get('applied') is not True or data.get(count) != 1):
            raise CreateError('Изменение не подтверждено. Проверьте состояние перед повтором.')

    @contextmanager
    def _locked(self):
        import fcntl
        with (self.client_dir / '.awg_config.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield

    def _live(self):
        return {parts[0]: parts[1:] for line in run('awg', 'show', 'awg0', 'allowed-ips').splitlines()
                if (parts := line.split())}

    def _install(self, text):
        with tempfile.NamedTemporaryFile(dir=self.config.parent, delete=False) as tmp:
            path = pathlib.Path(tmp.name)
            try:
                tmp.write(text.encode())
                tmp.flush()
                os.fsync(tmp.fileno())
                tmp.close()
                path.replace(self.config)
            finally:
                path.unlink(missing_ok=True)
        stripped = run('awg-quick', 'strip', 'awg0')
        run('awg', 'syncconf', 'awg0', '/dev/stdin', data=stripped)

    def clients(self, peers):
        try:
            return parse_clients(read_profile(self.config), peers)
        except (OSError, ValueError, CreateError):
            return {}

    def change(self, action, key, source):
        validate_key(key)
        if action not in ('pause', 'resume', 'delete'):
            raise ValueError()
        with self._locked():
            original = read_profile(self.config)
            live = self._live()
            entry = parse_clients(original, live).get(key)
            if not entry:
                raise ValueError()
            name, current, cidr, block = entry
            profile = self.client_dir / (name + '.conf')
            private, address = profile_identity(read_profile(profile), self.subnet)
            if (address in (source, str(self.server_ip)) or cidr != address + '/32'
                    or run('awg', 'pubkey', data=private+'\n').strip() != key):
                raise ValueError()
            if action != 'delete':
                if (current != key) != (action == 'resume'):
                    raise ValueError()
                # Reserve the address, but drop the original peer and its session.
                # Only a disposable public key is saved. The client file stays intact.
                if action == 'pause':
                    target = validate_key(run('awg', 'pubkey', data=run('awg', 'genkey')).strip())
                    if target in live:
                        raise ValueError()
                    new = block.replace('PublicKey = '+key, '# rjjvpn-paused '+key+'\nPublicKey = '+target)
                else:
                    target = key
                    new = block.replace('# rjjvpn-paused '+key+'\nPublicKey = '+current, 'PublicKey = '+key)
                if new == block:
                    raise ValueError()
                expected = dict(live)
                expected[target] = expected.pop(current)
                try:
                    self._install(original.replace(block, new, 1))
                    if self._live() != expected:
                        raise CreateError('Применение не подтверждено')
                except Exception:
                    self._install(original)
                    if self._live() != live:
                        raise CreateError('Проверьте состояние awg0')
                    raise
                return
        # The upstream remove command takes the same lock internally.
        self._cli('remove', name, '--yes')
        after = self._live()
        if (current in after or key in after or profile.exists()
                or '#_Name = '+name in read_profile(self.config).splitlines()):
            raise CreateError('Удаление не подтверждено')


def run(*args, data=None):
    return subprocess.run(args, input=data, text=True, capture_output=True,
                          timeout=12, check=True).stdout


def parse_clients(text, live):
    """Accept only the pinned manager's unambiguous IPv4 peer format."""
    clients = {}
    seen = set()
    for block in re.split(r'(?m)(?=^\[)', text):
        if not block.startswith('[Peer]\n'):
            continue
        name, = re.findall(r'(?m)^#_Name = ([A-Za-z][A-Za-z0-9_-]{0,63})$', block)
        current, = re.findall(r'(?m)^PublicKey = (\S+)$', block)
        cidr, = re.findall(r'(?m)^AllowedIPs = ([0-9.]+/32)$', block)
        key = current
        if '# rjjvpn-paused' in block:
            key, = re.findall(r'(?m)^# rjjvpn-paused (\S+)\nPublicKey = ', block)
            if key in live:
                raise ValueError()
        validate_key(key)
        validate_key(current)
        if (name in seen or cidr in seen or current in seen or key in clients
                or live.get(current) != [cidr]):
            raise ValueError()
        seen.update((current, name, cidr))
        clients[key] = (name, current, cidr, block)
    if len(clients) != len(live):
        raise ValueError()
    return clients
