"""Pure, side-effect-free building blocks for future peer management.

This module never calls awg or modifies a real configuration file.
"""
import base64
import binascii
import ipaddress
import re
from dataclasses import dataclass

SECTION = re.compile(r'^\s*\[([^]]+)\]\s*(?:[#;].*)?$', re.I)
FIELD = re.compile(r'^\s*([^#;=]+?)\s*=\s*(.*?)\s*$')

class ConfigError(ValueError):
    pass

def validate_key(key):
    try:
        raw = base64.b64decode(key, validate=True)
        if len(raw) != 32 or base64.b64encode(raw).decode() != key:
            raise ValueError()
    except (ValueError, binascii.Error, TypeError):
        raise ConfigError('Invalid public key') from None
    return key

@dataclass(frozen=True)
class Peer:
    public_key: str
    allowed_ips: tuple
    start: int
    end: int

def parse_peers(text):
    lines = text.splitlines(keepends=True)
    sections = []
    for index, line in enumerate(lines):
        match = SECTION.match(line.strip())
        if match:
            sections.append((index, match.group(1).lower()))
    if not sections or sections[0][1] != 'interface' or sum(kind == 'interface' for _, kind in sections) != 1:
        raise ConfigError('Configuration must contain exactly one Interface section first')
    if any(kind not in ('interface', 'peer') for _, kind in sections):
        raise ConfigError('Unknown configuration section')
    peers, seen = [], set()
    for n, (start, kind) in enumerate(sections):
        if kind != 'peer': continue
        end = sections[n+1][0] if n+1 < len(sections) else len(lines)
        fields = {}
        for line in lines[start+1:end]:
            match = FIELD.match(line.strip())
            if match:
                name = match.group(1).strip().lower()
                if name in fields:
                    raise ConfigError('Duplicate field in peer')
                fields[name] = match.group(2).strip()
            elif line.strip() and not line.lstrip().startswith(('#', ';')):
                raise ConfigError('Unrecognized line in peer')
        if 'publickey' not in fields or 'allowedips' not in fields:
            raise ConfigError('Peer is missing PublicKey or AllowedIPs')
        key = validate_key(fields['publickey'])
        if key in seen: raise ConfigError('Duplicate public key')
        seen.add(key)
        try:
            ips = tuple(ipaddress.ip_network(x.strip(), strict=False) for x in fields['allowedips'].split(','))
        except ValueError:
            raise ConfigError('Invalid AllowedIPs') from None
        peers.append(Peer(key, ips, start, end))
    return lines, peers

def remove_peer(text, public_key):
    """Remove only peer fields and header; preserve comments and other blocks."""
    validate_key(public_key)
    lines, peers = parse_peers(text)
    matches = [p for p in peers if p.public_key == public_key]
    if len(matches) != 1: raise ConfigError('Peer missing or ambiguous')
    peer = matches[0]
    preserved = [line for line in lines[peer.start+1:peer.end] if not line.strip() or line.lstrip().startswith(('#', ';'))]
    return ''.join(lines[:peer.start] + preserved + lines[peer.end:])

def append_peer(text, public_key, address):
    validate_key(public_key)
    _, peers = parse_peers(text)
    if any(peer.public_key == public_key for peer in peers):
        raise ConfigError('Public key already exists')
    try:
        ip = ipaddress.ip_interface(address)
    except ValueError:
        raise ConfigError('Invalid client address') from None
    if ip.version != 4 or ip.network.prefixlen != 32:
        raise ConfigError('Client address must be an IPv4 /32')
    if any(ip.ip in net for peer in peers for net in peer.allowed_ips if net.version == 4):
        raise ConfigError('Client address already occupied')
    return text.rstrip('\r\n') + f'\n\n[Peer]\nPublicKey = {public_key}\nAllowedIPs = {ip}\n'

def allocate_address(network, occupied):
    """Exclude every occupied address or subnet, including interface addresses."""
    try:
        subnet = ipaddress.ip_network(network, strict=True)
        if subnet.version != 4: raise ValueError()
        used = [ipaddress.ip_network(item, strict=False) for item in occupied]
    except ValueError:
        raise ConfigError('Invalid address or network') from None
    for address in subnet.hosts():
        if not any(item.version == 4 and address in item for item in used):
            return str(address) + '/32'
    raise ConfigError('No free addresses')

def occupied_addresses(server_config, client_configs, live_allowed_ips, database_addresses):
    """Return occupied networks from supplied snapshots; never access files."""
    _, peers = parse_peers(server_config)
    result = {str(net) for peer in peers for net in peer.allowed_ips}
    try:
        for item in (*live_allowed_ips, *database_addresses):
            result.add(str(ipaddress.ip_network(item, strict=False)))
        for text in (server_config, *client_configs):
            section = ''
            for line in text.splitlines():
                match = SECTION.match(line.strip())
                if match:
                    section = match.group(1).lower()
                    continue
                field = FIELD.match(line.strip())
                if section == 'interface' and field and field.group(1).strip().lower() == 'address':
                    for value in field.group(2).split(','):
                        address = ipaddress.ip_interface(value.strip()).ip
                        result.add(str(ipaddress.ip_network(str(address), strict=False)))
    except ValueError:
        raise ConfigError('Invalid occupied address') from None
    return sorted(result)
