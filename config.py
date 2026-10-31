"""Pure configuration helpers. No passwords, SSH or server mutations here."""
import base64
import ipaddress
import re

OBFUSCATION = {
    'Jc', 'Jmin', 'Jmax', 'S1', 'S2', 'S3', 'S4', 'H1', 'H2', 'H3', 'H4',
    'I1', 'I2', 'I3', 'I4', 'I5', 'HeaderProtectionKey', 'ContentPaddingAddition',
    'RekeyAfterTime', 'RekeyTimeout', 'RejectAfterTime', 'KeepaliveTimeout',
    'MaxHandshakeAttempts', 'RandomTrailers', 'DisableCookies',
}

def parse_config(text):
    """Preserve repeated peer sections; reject duplicates within a section."""
    result = []
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(('#', ';')):
            continue
        if line.startswith('[') and line.endswith(']'):
            name = line[1:-1]
            if name not in ('Interface', 'Peer'):
                raise ValueError('Unknown configuration section')
            current = {}
            result.append((name, current))
        elif '=' in line and current is not None:
            key, value = (s.strip() for s in line.split('=', 1))
            if key in current:
                raise ValueError('Duplicate configuration field: ' + key)
            current[key] = value
        else:
            raise ValueError('Invalid configuration line')
    if not result or result[0][0] != 'Interface' or sum(n == 'Interface' for n, _ in result) != 1:
        raise ValueError('Exactly one leading Interface is required')
    return result

def key_is_valid(value):
    try:
        return len(base64.b64decode(value, validate=True)) == 32
    except (ValueError, TypeError):
        return False

def tunnel_config(text, expected_exit):
    sections = parse_config(text)
    if len(sections) != 2 or sections[1][0] != 'Peer':
        raise ValueError('A tunnel profile must have exactly one peer')
    interface, peer = sections[0][1], sections[1][1]
    if not key_is_valid(interface.get('PrivateKey')) or not key_is_valid(peer.get('PublicKey')):
        raise ValueError('Invalid VPN key')
    endpoint = peer.get('Endpoint', '')
    match = re.fullmatch(r'([0-9.]+):(\d+)', endpoint)
    if not match or str(ipaddress.IPv4Address(match[1])) != str(ipaddress.IPv4Address(expected_exit)):
        raise ValueError('Exit endpoint must match the selected public IPv4')
    if not 1 <= int(match[2]) <= 65535:
        raise ValueError('Invalid exit UDP port')
    forbidden = {'PreUp', 'PostUp', 'PreDown', 'PostDown', 'SaveConfig'}
    if forbidden & interface.keys():
        raise ValueError('Client profiles with executable hooks are not accepted')
    allowed = {'PrivateKey', 'Address', 'MTU', 'DNS', 'Table'} | OBFUSCATION
    if interface.keys() - allowed:
        raise ValueError('Unknown client Interface fields')
    if peer.keys() - {'PublicKey', 'PresharedKey', 'Endpoint', 'AllowedIPs', 'PersistentKeepalive'}:
        raise ValueError('Unknown client Peer fields')
    if 'PresharedKey' in peer and not key_is_valid(peer['PresharedKey']):
        raise ValueError('Invalid preshared key')
    addresses = [ipaddress.ip_interface(s.strip()) for s in interface.get('Address', '').split(',')]
    if not any(a.version == 4 for a in addresses):
        raise ValueError('Missing IPv4 tunnel address')
    routes = [ipaddress.ip_network(s.strip()) for s in peer.get('AllowedIPs', '').split(',')]
    if ipaddress.ip_network('0.0.0.0/0') not in routes:
        raise ValueError('Exit profile must carry the default IPv4 route')
    interface.pop('DNS', None)
    interface['Table'] = 'off'
    peer['AllowedIPs'] = '0.0.0.0/0, ::/0'
    peer['PersistentKeepalive'] = '25'
    interface.setdefault('MTU', '1280')
    return '\n\n'.join('[' + name + ']\n' + '\n'.join(k + ' = ' + v for k, v in values.items()) for name, values in sections) + '\n'

def choose_subnet(occupied, candidates):
    nets = [ipaddress.ip_network(n, strict=False) for n in occupied if ipaddress.ip_network(n, strict=False).prefixlen != 0]
    for candidate in candidates:
        net = ipaddress.ip_network(candidate)
        if all(net.version != n.version or not net.overlaps(n) for n in nets):
            return str(next(net.hosts())) + '/' + str(net.prefixlen)
    raise ValueError('No free private subnet; select subnets manually')

def render_asset(text, entry_address, exit_ip):
    iface = ipaddress.IPv4Interface(entry_address)
    return (text.replace('AWG1_ENDPOINT="CHANGE_ME"', 'AWG1_ENDPOINT="' + str(ipaddress.IPv4Address(exit_ip)) + '"')
            .replace(r'172\.16\.17\.1/24', re.escape(str(iface)))
            .replace('172.16.17.0/24', str(iface.network))
            .replace('172.16.17.1/24', str(iface))
            .replace('172.16.17.1', str(iface.ip)))
