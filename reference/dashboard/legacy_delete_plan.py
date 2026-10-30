"""Strict, side-effect-free deletion planning for legacy managed peers."""
import ipaddress
import re
from staff_store import validate_key


def plan_legacy_delete(config, name, key, ip, runtime, profile_key):
    """Refuse unless metadata, generated config, profile and runtime agree.

    runtime must contain only allowed_ips, preshared_key_present and
    persistent_keepalive values obtained directly from the current interface.
    This planner does not read files or alter live peers.
    """
    if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,31}', name):
        raise ValueError('Invalid managed name')
    validate_key(key)
    if profile_key != key:
        raise ValueError('Profile key and managed key differ')
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError('Invalid managed IP') from None
    if address.version != 4 or address not in ipaddress.ip_network('10.99.0.0/24') or address in (ipaddress.ip_address('10.99.0.0'), ipaddress.ip_address('10.99.0.1'), ipaddress.ip_address('10.99.0.255')):
        raise ValueError('Invalid managed IP')
    expected_address = str(address) + '/32'
    if runtime != {'allowed_ips': expected_address, 'preshared_key_present': False, 'persistent_keepalive': 0}:
        raise ValueError('Unsupported or inconsistent live peer')
    marker = '# VPNMANAGER:' + name
    block = f'\n{marker}\n[Peer]\nPublicKey = {key}\nAllowedIPs = {expected_address}\n'
    if sum(line.strip() == marker for line in config.splitlines()) != 1 or config.count(block) != 1:
        raise ValueError('Managed peer block is missing or ambiguous')
    tail = config.split(block, 1)[1]
    for line in tail.splitlines():
        line = line.strip()
        if not line or line.startswith(('#', ';')): continue
        if line.startswith('['): break
        raise ValueError('Managed peer has unsupported extra attributes')
    lines = config.splitlines()
    if sum(line.strip().lower().startswith('publickey') and line.partition('=')[2].strip() == key for line in lines) != 1:
        raise ValueError('Public key appears more than once')
    in_peer = False
    for line in config.replace(block, '', 1).splitlines():
        line = line.strip()
        if line.startswith('['): in_peer = line.lower() == '[peer]'
        elif in_peer and line.partition('=')[0].strip().lower() == 'allowedips':
            try:
                networks = [ipaddress.ip_network(part.strip(), strict=False) for part in line.partition('=')[2].split(',')]
            except ValueError:
                raise ValueError('Invalid allowed IPs in another peer') from None
            if any(address in network for network in networks if network.version == 4):
                raise ValueError('Managed address overlaps another peer')
    return {'candidate': config.replace(block, '', 1), 'address': expected_address, 'public_key': key, 'managed_name': name}
