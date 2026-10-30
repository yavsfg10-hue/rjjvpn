"""Narrow awg0 adapter; deliberately not connected to HTTP or service startup.

The caller must hold /run/vpn-manager.lock and have explicit authorization
before any method that changes the live interface is used.
"""
import ipaddress
import re
import subprocess
from client_config import OBFUSCATION
from peer_model import ConfigError, validate_key

class AwgError(RuntimeError): pass

class Awg0Adapter:
    def __init__(self, binary='/usr/bin/awg'):
        self.binary = binary

    def _run(self, *args):
        try:
            result = subprocess.run([self.binary, *args], capture_output=True, text=True, timeout=10, check=True)
        except (OSError, subprocess.SubprocessError):
            raise AwgError('AmneziaWG operation failed') from None
        return result.stdout

    def peers(self):
        rows = {}
        for line in self._run('show','awg0','allowed-ips').splitlines():
            parts=line.split()
            if len(parts) < 2: raise AwgError('Invalid interface response')
            key=validate_key(parts[0])
            if key in rows: raise AwgError('Duplicate peer')
            try:
                rows[key] = tuple(ipaddress.ip_network(item.strip(),strict=False) for item in ' '.join(parts[1:]).split(','))
            except ValueError: raise AwgError('Invalid interface address') from None
        return rows

    def public_key(self):
        return validate_key(self._run('show','awg0','public-key').strip())

    def listen_port(self):
        value=self._run('show','awg0','listen-port').strip()
        if not value.isdecimal() or not 1 <= int(value) <= 65535: raise AwgError('Invalid listen port')
        return value

    def runtime_obfuscation(self):
        fields={}
        for line in self._run('show','awg0').splitlines():
            match=re.match(r'^\s*([A-Za-z0-9]+)\s*:\s*(.*?)\s*$',line)
            if match and match.group(1).lower() in OBFUSCATION:
                key=match.group(1).lower()
                if key in fields: raise AwgError('Duplicate runtime parameter')
                fields[key]=match.group(2)
        return fields

    @staticmethod
    def _address(address):
        try:
            ip=ipaddress.ip_interface(address)
            if ip.version != 4 or ip.network.prefixlen != 32: raise ValueError()
            return ip
        except ValueError: raise ConfigError('Client address must be IPv4 /32') from None

    def address_for(self, key):
        validate_key(key)
        networks = self.peers().get(key)
        if networks is None: return None
        return ', '.join(str(item) for item in networks)

    def address_conflicts(self, address):
        ip = self._address(address)
        return any(ip.ip in network for networks in self.peers().values() for network in networks if network.version == 4)

    def add(self, key, address):
        validate_key(key); ip=self._address(address); peers=self.peers()
        if key in peers or any(ip.ip in network for networks in peers.values() for network in networks if network.version == 4):
            raise AwgError('Peer or address already exists')
        self._run('set','awg0','peer',key,'allowed-ips',str(ip))
        if self.address_for(key) != str(ip): raise AwgError('Peer state verification failed')

    def remove_exact(self, key, address):
        validate_key(key); ip=self._address(address)
        if self.address_for(key) != str(ip): raise AwgError('Peer no longer matches expected address')
        self._run('set','awg0','peer',key,'remove')
        if self.address_for(key) is not None: raise AwgError('Peer removal verification failed')
