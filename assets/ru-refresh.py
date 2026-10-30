#!/usr/bin/env python3
"""Refresh only the RU ipset without touching routes or a live set on failure."""
import fcntl
import ipaddress
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import urllib.request

ZONE = Path('/root/awg/ru.zone')
URL = 'https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone'

def parse_zone(text):
    if len(text) > 2000000: raise ValueError('zone too large')
    networks = []
    for line in text.splitlines():
        line = line.strip()
        if not line: continue
        net = ipaddress.ip_network(line, strict=True)
        if net.version != 4 or not net.is_global or net.prefixlen < 8: raise ValueError('invalid network')
        networks.append(str(net))
    if not 1000 <= len(networks) <= 50000: raise ValueError('unexpected number of networks')
    return list(dict.fromkeys(networks))

def run(*cmd, data=None):
    return subprocess.run(cmd, input=data, text=True, capture_output=True, check=True, timeout=45)

def refresh():
    request = urllib.request.Request(URL, headers={'User-Agent':'rjjVPN-network-refresh/1.0'})
    with urllib.request.urlopen(request, timeout=20) as response:
        networks = parse_zone(response.read(2000001).decode('ascii'))
    run('ipset', 'list', 'ru', '-terse')
    name = 'rjjtmp' + secrets.token_hex(5)
    run('ipset', 'create', name, 'hash:net')
    try:
        run('ipset', 'restore', data=''.join('add '+name+' '+net+' -exist\n' for net in networks))
        run('ipset', 'swap', name, 'ru')
    finally:
        subprocess.run(['ipset','destroy',name], capture_output=True, timeout=10)
    fd, temp = tempfile.mkstemp(prefix='.ru-zone-', dir=ZONE.parent)
    try:
        with os.fdopen(fd, 'w', encoding='ascii', newline='\n') as stream:
            os.fchmod(stream.fileno(),0o600)
            stream.write('\n'.join(networks)+'\n'); stream.flush(); os.fsync(stream.fileno())
        os.replace(temp, ZONE)
    finally:
        if os.path.exists(temp): os.unlink(temp)
    print('Updated RU network prefixes:', len(networks))

if __name__ == '__main__':
    with open('/root/awg/awg-routing.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        refresh()
