#!/usr/bin/env python3
"""Scoped IPv4 Russian egress for the existing rjjVPN cascade."""
import ipaddress
import os
import pathlib
import re
import secrets
import subprocess
import sys
import tempfile
import urllib.request

NETS='rjj_ru_nets'
DOMAINS='rjj_ru_domains'
CHAIN='RJJ_RU_SPLIT'
SUBNET='10.99.0.0/24'
MARK='0x40000000/0x40000000'
PRIORITY=1090
FALLBACK_PRIORITY=1091
ZONE=pathlib.Path('/etc/rjjvpn/ru-aggregated.zone')
URL='https://www.ipdeny.com/ipblocks/data/aggregated/ru-aggregated.zone'
SPECIAL=('0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','198.18.0.0/15','224.0.0.0/4','240.0.0.0/4')


def run(*args, input=None, check=True):
    return subprocess.run(args, input=input, text=True, capture_output=True, check=check, timeout=45)


def parse_zone(text):
    if len(text)>2_000_000: raise ValueError('Country list too large')
    networks=[]
    for raw in text.splitlines():
        raw=raw.strip()
        if not raw: continue
        network=ipaddress.ip_network(raw,strict=True)
        if network.version!=4 or not network.is_global or network.prefixlen<8:
            raise ValueError('Country list contains invalid or non-public range')
        networks.append(str(network))
    if not 1000<=len(networks)<=50000: raise ValueError('Country list has an unexpected size')
    return tuple(dict.fromkeys(networks))


def download():
    request=urllib.request.Request(URL,headers={'User-Agent':'rjjVPN-route-updater/1.0'})
    with urllib.request.urlopen(request,timeout=20) as response:
        return parse_zone(response.read(2_000_001).decode('ascii'))


def persist(networks):
    ZONE.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd,name=tempfile.mkstemp(prefix='.ru-zone-',dir=ZONE.parent)
    try:
        with os.fdopen(fd,'w',encoding='ascii',newline='\n') as stream:
            os.fchmod(stream.fileno(),0o600); stream.write('\n'.join(networks)+'\n');stream.flush();os.fsync(stream.fileno())
        os.replace(name,ZONE)
    finally:
        if os.path.exists(name): os.unlink(name)


def load_networks(networks):
    """Populate an isolated set then swap, retaining old entries on failure."""
    temp='rjjtmp'+secrets.token_hex(5)
    run('ipset','create',NETS,'hash:net','family','inet','hashsize','4096','maxelem','65536','-exist')
    run('ipset','create',temp,'hash:net','family','inet','hashsize','4096','maxelem','65536')
    try:
        commands=''.join('add '+temp+' '+n+' -exist\n' for n in networks)
        run('ipset','restore',input=commands)
        run('ipset','swap',temp,NETS)
    finally:
        run('ipset','destroy',temp,check=False)


def rule_exists(priority, marker):
    text=run('ip','-4','rule','show').stdout
    matches=[line for line in text.splitlines() if line.split(':',1)[0].strip()==str(priority)]
    if not matches:return False
    if len(matches)!=1 or 'from '+SUBNET not in matches[0] or 'fwmark 0x40000000' not in matches[0] or marker not in matches[0]:
        raise RuntimeError('Policy rule priority already occupied: '+str(priority))
    return True


def ensure_iptables(table,chain,rule,insert=False):
    cmd=['iptables','-t',table]
    if run(*cmd,'-C',chain,*rule,check=False).returncode:
        run(*cmd,'-I' if insert else '-A',chain,*rule)


def apply():
    if not ZONE.is_file(): raise RuntimeError('Saved country list missing')
    networks=parse_zone(ZONE.read_text(encoding='ascii'))
    route=run('ip','-4','route','get','1.1.1.1').stdout.split()
    if 'dev' not in route: raise RuntimeError('Cannot identify WAN')
    wan=route[route.index('dev')+1]
    if not wan or wan in ('awg0','awg1','lo'): raise RuntimeError('Unsafe WAN')
    existing_mark=rule_exists(PRIORITY,'lookup main')
    existing_drop=rule_exists(FALLBACK_PRIORITY,'unreachable')
    load_networks(networks)
    run('ipset','create',DOMAINS,'hash:ip','family','inet','timeout','86400','maxelem','262144','-exist')
    if run('iptables','-t','mangle','-S',CHAIN,check=False).returncode:
        run('iptables','-t','mangle','-N',CHAIN)
    for network in SPECIAL:
        ensure_iptables('mangle',CHAIN,['-d',network,'-j','RETURN'])
    for name in (NETS,DOMAINS):
        ensure_iptables('mangle',CHAIN,['-m','set','--match-set',name,'dst','-j','MARK','--set-xmark',MARK])
    ensure_iptables('nat','POSTROUTING',['-s',SUBNET,'-o',wan,'-m','comment','--comment','rjjvpn-ru-split','-j','MASQUERADE'])
    ensure_iptables('filter','FORWARD',['-i','awg0','-o',wan,'-s',SUBNET,'-m','comment','--comment','rjjvpn-ru-split','-j','ACCEPT'])
    ensure_iptables('filter','FORWARD',['-i',wan,'-o','awg0','-d',SUBNET,'-m','conntrack','--ctstate','RELATED,ESTABLISHED','-m','comment','--comment','rjjvpn-ru-split','-j','ACCEPT'])
    if not existing_mark: run('ip','-4','rule','add','priority',str(PRIORITY),'from',SUBNET,'fwmark',MARK,'lookup','main')
    if not existing_drop: run('ip','-4','rule','add','priority',str(FALLBACK_PRIORITY),'from',SUBNET,'fwmark',MARK,'unreachable')
    ensure_iptables('mangle','PREROUTING',['-i','awg0','-s',SUBNET,'-m','comment','--comment','rjjvpn-ru-split','-j',CHAIN],insert=True)
    print('RU routing ready; WAN:',wan,'prefixes:',len(networks))


def refresh():
    networks=download()
    persist(networks)
    load_networks(networks)
    print('RU prefix list updated:',len(networks))


def remove_rule(table, chain, rule):
    for _ in range(10):
        if run('iptables','-t',table,'-C',chain,*rule,check=False).returncode: return
        run('iptables','-t',table,'-D',chain,*rule)
    raise RuntimeError('Too many matching rules')


def remove(wan):
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',wan) or wan in ('awg0','awg1','lo'):
        raise ValueError('Invalid rollback WAN')
    remove_rule('mangle','PREROUTING',['-i','awg0','-s',SUBNET,'-m','comment','--comment','rjjvpn-ru-split','-j',CHAIN])
    if rule_exists(PRIORITY,'lookup main'):
        run('ip','-4','rule','del','priority',str(PRIORITY),'from',SUBNET,'fwmark',MARK,'lookup','main')
    if rule_exists(FALLBACK_PRIORITY,'unreachable'):
        run('ip','-4','rule','del','priority',str(FALLBACK_PRIORITY),'from',SUBNET,'fwmark',MARK,'unreachable')
    remove_rule('nat','POSTROUTING',['-s',SUBNET,'-o',wan,'-m','comment','--comment','rjjvpn-ru-split','-j','MASQUERADE'])
    remove_rule('filter','FORWARD',['-i','awg0','-o',wan,'-s',SUBNET,'-m','comment','--comment','rjjvpn-ru-split','-j','ACCEPT'])
    remove_rule('filter','FORWARD',['-i',wan,'-o','awg0','-d',SUBNET,'-m','conntrack','--ctstate','RELATED,ESTABLISHED','-m','comment','--comment','rjjvpn-ru-split','-j','ACCEPT'])
    if not run('iptables','-t','mangle','-S',CHAIN,check=False).returncode:
        run('iptables','-t','mangle','-F',CHAIN);run('iptables','-t','mangle','-X',CHAIN)
    for name in (DOMAINS,NETS): run('ipset','destroy',name,check=False)
    print('RU route rules removed')


def main():
    if os.geteuid()!=0: raise SystemExit('root required')
    os.umask(0o077)
    if sys.argv[1:]==['apply']:apply()
    elif sys.argv[1:]==['refresh']:refresh()
    elif len(sys.argv)==3 and sys.argv[1]=='remove':remove(sys.argv[2])
    elif sys.argv[1:]==['download']:
        networks=download();persist(networks);print('RU prefixes saved:',len(networks))
    else:raise SystemExit('Usage: rjjvpn_ru_route.py apply|refresh|download')


if __name__=='__main__':main()
