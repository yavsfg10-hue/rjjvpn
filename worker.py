"""Privileged server-side worker. Stdout is JSON; callers must not log profile data."""
import base64
import datetime
import ipaddress
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from config import OBFUSCATION, parse_config

ROOT = pathlib.Path('/root/cascade-setup')

def command(args, data=None, check=True):
    p = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    if p.returncode and check:
        raise RuntimeError('Remote command failed: ' + args[0])
    return p.stdout.decode().strip()

def scope_args(kind, container=None):
    return ['docker', 'exec', '-i', container] if kind == 'docker' else []

def scope_read(path, prefix):
    return command(prefix + ['cat', path])

def scope_write(path, content, prefix):
    # All paths are internal constants, never supplied by the user.
    command(prefix + ['sh', '-c', 'umask 077; cat > "$1.tmp-cascade" && chmod 600 "$1.tmp-cascade" && mv "$1.tmp-cascade" "$1"', 'sh', path], content.encode())

def installation(kind, container=None):
    prefix = scope_args(kind, container)
    path = '/opt/amnezia/awg/awg0.conf' if kind == 'docker' else '/etc/amnezia/amneziawg/awg0.conf'
    text = scope_read(path, prefix)
    interface = parse_config(text)[0][1]
    address = next(a.strip() for a in interface['Address'].split(',') if ':' not in a)
    generation = '3.1' if 'HeaderProtectionKey' in interface else '2.0'
    if kind == 'docker':
        port_map = json.loads(command(['docker', 'inspect', container]))[0]['NetworkSettings']['Ports']
        bindings = port_map.get(interface['ListenPort'] + '/udp') or []
        ports = {int(b['HostPort']) for b in bindings}
        if len(ports) != 1:
            raise RuntimeError('Container needs one unambiguous published UDP port')
        port = ports.pop()
    else:
        port = int(interface['ListenPort'])
    return dict(kind=kind, container=container, address=address, generation=generation, port=port,
                managed=pathlib.Path('/root/awg/manage_amneziawg.sh').exists() if kind == 'native' else False)

def inventory():
    osinfo = {}
    for line in pathlib.Path('/etc/os-release').read_text().splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            osinfo[k] = v.strip('"')
    # Derive the source address locally: do not disclose the server IP to a third party.
    default_route = json.loads(command(['ip', '-j', '-4', 'route', 'get', '1.1.1.1']))
    public = str(ipaddress.IPv4Address(default_route[0]['prefsrc']))
    ips = json.loads(command(['ip', '-j', '-4', 'address', 'show']))
    addresses = [a['local'] for i in ips for a in i.get('addr_info', [])]
    routes = json.loads(command(['ip', '-j', '-4', 'route', 'show', 'table', 'all']))
    networks = [r['dst'] for r in routes if r.get('dst') not in (None, 'default')]
    containers, installs = [], []
    if shutil.which('docker'):
        raw = command(['docker', 'ps', '-a', '--format', '{{.Names}}'], check=False)
        containers = raw.splitlines()
        if 'amnezia-awg2' in containers:
            installs.append(installation('docker', 'amnezia-awg2'))
    if pathlib.Path('/etc/amnezia/amneziawg/awg0.conf').exists():
        installs.append(installation('native'))
    if shutil.which('docker'):
        network_ids = command(['docker', 'network', 'ls', '-q'], check=False).splitlines()
        for network_id in network_ids:
            for net in json.loads(command(['docker', 'network', 'inspect', network_id])):
                networks.extend(c['Subnet'] for c in net.get('IPAM', {}).get('Config', []) if 'Subnet' in c)
    sockets = command(['ss', '-H', '-lntup'])
    used_ports = sorted({int(m) for m in re.findall(r':(\d+)\s', sockets)})
    services = command(['systemctl', 'list-units', '--state=running', '--type=service', '--no-legend', '--plain'])
    known_services = [line.split()[0] for line in services.splitlines()
                      if re.search(r'nginx|apache|caddy|mysql|postgres|mongo|x-ui|tailscale|docker', line, re.I)]
    table100 = command(['ip', '-4', 'route', 'show', 'table', '100'], check=False)
    mark_rules = command(['ip', '-4', 'rule', 'show'])
    ipv6_disabled = pathlib.Path('/proc/sys/net/ipv6/conf/all/disable_ipv6').read_text().strip() == '1'
    sets = command(['ipset', 'list', '-name'], check=False).splitlines() if shutil.which('ipset') else []
    custom_paths = ['/root/awg/awg-routing.sh', '/etc/awg-ru-dns.conf',
                    '/etc/systemd/system/awg-domain-routing.service']
    custom_routing = bool({'ru', 'ru_domains'} & set(sets)) or any(pathlib.Path(p).exists() for p in custom_paths)
    owner_path = ROOT / 'owner.json'
    owner_id = json.loads(owner_path.read_text()).get('run_id') if owner_path.exists() else None
    occupied_paths = [p for p in ('/root/awg', '/root/rjjvpn-dashboard', '/etc/amnezia/amneziawg/awg0.conf', '/etc/amnezia/amneziawg/awg1.conf', '/etc/systemd/system/rjjvpn-dashboard.service') if pathlib.Path(p).exists()]
    return dict(occupied_paths=occupied_paths, os=osinfo.get('ID'), version=osinfo.get('VERSION_ID'), arch=os.uname().machine,
                kernel=os.uname().release, public_ip=public, public_on_interface=public in addresses,
                addresses=addresses, networks=networks, containers=containers,
                installations=installs, used_ports=used_ports, services=known_services,
                existing_awg1=pathlib.Path('/etc/amnezia/amneziawg/awg1.conf').exists(),
                routing_conflict=bool(table100 or re.search(r'fwmark 0x1(?:\s|/)', mark_rules)
                                      or re.search(r'^\s*(?:9999|10000|10001):', mark_rules, re.MULTILINE)
                                      or custom_routing),
                ipv6_disabled=ipv6_disabled,
                managed_run=owner_path.exists(), owner_run_id=owner_id)

def peer(kind, endpoint, name, container=None):
    """Add just one peer. Never restart a container or rewrite existing peer blocks."""
    if not re.fullmatch(r'cascade-[a-f0-9]{12}', name):
        raise ValueError('Invalid managed peer name')
    ipaddress.IPv4Address(endpoint)
    ROOT.mkdir(mode=0o700, exist_ok=True)
    output = ROOT / (name + '.conf')
    info = installation(kind, container)
    prefix = scope_args(kind, container)
    if output.exists():
        client = output.read_text()
        private = parse_config(client)[0][1]['PrivateKey']
        pub = command(prefix + ['awg', 'pubkey'], (private + '\n').encode())
        if pub not in command(prefix + ['awg', 'show', 'awg0', 'peers']).splitlines():
            raise RuntimeError('Saved peer no longer exists; refusing to silently replace keys')
        return {'profile': client, 'generation': info['generation']}
    if kind == 'native' and info['managed']:
        command(['bash', '/root/awg/manage_amneziawg.sh', 'add', name, '--json'])
        client = pathlib.Path('/root/awg/' + name + '.conf').read_text()
    else:
        path = '/opt/amnezia/awg/awg0.conf' if kind == 'docker' else '/etc/amnezia/amneziawg/awg0.conf'
        original = scope_read(path, prefix)
        sections = parse_config(original)
        interface = sections[0][1]
        if interface.get('SaveConfig', '').lower() == 'true':
            raise RuntimeError('SaveConfig=true installations are not supported')
        server_iface = ipaddress.IPv4Interface(info['address'])
        if server_iface.network.prefixlen < 16:
            raise RuntimeError('Unexpectedly large VPN subnet')
        reserved = [ipaddress.ip_network(str(server_iface.ip) + '/32')]
        for section, values in sections[1:]:
            for addr in values.get('AllowedIPs', '').split(','):
                if addr.strip():
                    reserved.append(ipaddress.ip_network(addr.strip(), strict=False))
        live = command(prefix + ['awg', 'show', 'awg0', 'allowed-ips'])
        for line in live.splitlines():
            for cidr in line.split()[1:]:
                for value in cidr.split(','):
                    if value and value != '(none)':
                        reserved.append(ipaddress.ip_network(value, strict=False))
        # Append an address beyond the current highest one: Amnezia versions that
        # allocate after the last peer must not later reuse an existing address.
        occupied_in_subnet = [int(n.broadcast_address) for n in reserved
                              if n.version == 4 and n.subnet_of(server_iface.network)]
        highest = max(occupied_in_subnet, default=int(server_iface.ip))
        address = next((a for a in server_iface.network.hosts() if int(a) > highest
                        and all(n.version != 4 or a not in n for n in reserved)), None)
        if address is None:
            raise RuntimeError('No free address for the cascade peer')
        private = command(prefix + ['awg', 'genkey'])
        public = command(prefix + ['awg', 'pubkey'], (private + '\n').encode())
        psk = command(prefix + ['awg', 'genpsk'])
        server_public = command(prefix + ['awg', 'show', 'awg0', 'public-key'])
        table_path = '/opt/amnezia/awg/clientsTable'
        old_table = None
        table = None
        if kind == 'docker':
            old_table = scope_read(table_path, prefix)
            table = json.loads(old_table)
            if not isinstance(table, list) or any(not isinstance(t, dict) or 'clientId' not in t for t in table):
                raise RuntimeError('Unknown clientsTable format; no changes made')
            table.append({'clientId': public, 'userData': {'clientName': name,
                          'creationDate': datetime.date.today().isoformat()}})
        new = original.rstrip() + f'\n\n# {name}\n[Peer]\nPublicKey = {public}\nPresharedKey = {psk}\nAllowedIPs = {address}/32\n'
        backup = path + '.backup-' + name
        scope_write(backup, original + '\n', prefix)
        if old_table is not None:
            scope_write(table_path + '.backup-' + name, old_table, prefix)
        # Detect concurrent app writes immediately before installing a new config.
        if scope_read(path, prefix) != original or (old_table is not None and scope_read(table_path, prefix) != old_table):
            raise RuntimeError('Amnezia configuration changed concurrently; retry with app management closed')
        keyfile = '/tmp/' + name + '.psk'
        try:
            scope_write(path, new, prefix)
            if table is not None:
                scope_write(table_path, json.dumps(table, ensure_ascii=False), prefix)
            scope_write(keyfile, psk + '\n', prefix)
            command(prefix + ['awg', 'set', 'awg0', 'peer', public, 'preshared-key', keyfile,
                              'allowed-ips', str(address) + '/32'])
        except Exception:
            scope_write(path, original + '\n', prefix)
            if old_table is not None:
                scope_write(table_path, old_table, prefix)
            command(prefix + ['awg', 'set', 'awg0', 'peer', public, 'remove'], check=False)
            raise
        finally:
            command(prefix + ['rm', '-f', keyfile], check=False)
        lines = ['[Interface]', 'PrivateKey = ' + private, 'Address = ' + str(address) + '/32', 'MTU = 1280']
        lines += [k + ' = ' + v for k, v in interface.items() if k in OBFUSCATION]
        lines += ['', '[Peer]', 'PublicKey = ' + server_public, 'PresharedKey = ' + psk,
                  'Endpoint = ' + endpoint + ':' + str(info['port']),
                  'AllowedIPs = 0.0.0.0/0, ::/0', 'PersistentKeepalive = 33']
        client = '\n'.join(lines) + '\n'
    # Owner-only atomic persistence. The profile is returned only over encrypted SSH.
    fd = os.open(str(output) + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(client)
    os.replace(str(output) + '.tmp', output)
    return {'profile': client, 'generation': info['generation']}

def main():
    request = json.loads(base64.b64decode(sys.argv[1]))
    action = request.pop('action')
    if action == 'inventory':
        result = inventory()
    elif action == 'peer':
        result = peer(**request)
    else:
        raise ValueError('Unknown worker action')
    print(json.dumps(result))

if __name__ == '__main__':
    main()
