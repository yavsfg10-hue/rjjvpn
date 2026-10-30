"""Pure switch planning: never reads files or changes a VPN interface."""
import ipaddress
import re
from peer_model import ConfigError, FIELD, parse_peers, validate_key


def _single_address(peer):
    if len(peer.allowed_ips) != 1 or peer.allowed_ips[0].version != 4 or peer.allowed_ips[0].prefixlen != 32:
        raise ConfigError('Only one IPv4 /32 per client is supported')
    return str(peer.allowed_ips[0])


def plan_pause(config, live, key, profile_key):
    validate_key(key)
    if key != profile_key:
        raise ConfigError('Profile does not match peer')
    lines, peers = parse_peers(config)
    found = [peer for peer in peers if peer.public_key == key]
    if len(found) != 1: raise ConfigError('Peer missing or ambiguous')
    peer = found[0]
    address = _single_address(peer)
    if live.get(key) != {'allowed_ips': address, 'preshared_key_present': False, 'persistent_keepalive': 0}:
        raise ConfigError('Unsupported or inconsistent live peer')
    for other in peers:
        if other.public_key != key and any(ipaddress.ip_interface(address).ip in net for net in other.allowed_ips if net.version == 4):
            raise ConfigError('Peer address overlaps another peer')
    fields = [FIELD.match(line.strip()) for line in lines[peer.start+1:peer.end]]
    if any(m and m.group(1).strip().lower() not in ('publickey','allowedips') for m in fields):
        raise ConfigError('Peer contains unsupported attributes')
    # Manager markers precede their peer and must travel with it; trailing
    # comments may belong to the next peer, so do not capture them.
    start=peer.start
    if start and re.fullmatch(r'# VPNMANAGER:[A-Za-z][A-Za-z0-9_-]{0,31}',lines[start-1].strip()):
        start-=1
    end=peer.start+1
    for index in range(peer.start+1,peer.end):
        if FIELD.match(lines[index].strip()): end=index+1
    block=''.join(lines[start:end])
    candidate=''.join(lines[:start]+lines[end:])
    parse_peers(candidate)
    return {'config':candidate,'peer_block':block,'address':address,'public_key':key}


def plan_resume(config, live, snapshot, profile_key):
    key=validate_key(snapshot['public_key'])
    if key != profile_key: raise ConfigError('Profile does not match peer')
    address=ipaddress.ip_interface(snapshot['address'])
    if address.version != 4 or address.network.prefixlen != 32: raise ConfigError('Invalid reserved address')
    _, peers=parse_peers(config)
    if any(peer.public_key==key for peer in peers) or key in live:
        raise ConfigError('Peer already exists')
    if any(address.ip in net for peer in peers for net in peer.allowed_ips if net.version == 4):
        raise ConfigError('Reserved address is occupied in config')
    for data in live.values():
        for value in data.get('allowed_ips','').split(','):
            if value.strip() and address.ip in ipaddress.ip_network(value.strip(),strict=False):
                raise ConfigError('Reserved address is occupied live')
    block=snapshot['peer_block']
    for line in block.splitlines()[1:]:
        match=FIELD.match(line.strip())
        if match and match.group(1).strip().lower() not in ('publickey','allowedips'):
            raise ConfigError('Saved peer contains unsupported attributes')
    _, saved=parse_peers('[Interface]\nPrivateKey = placeholder\n'+block)
    if len(saved)!=1 or saved[0].public_key!=key or _single_address(saved[0])!=str(address):
        raise ConfigError('Saved peer block is invalid')
    candidate=config.rstrip('\r\n')+'\n\n'+block
    parse_peers(candidate)
    return {'config':candidate,'address':str(address),'public_key':key}
