#!/usr/bin/env python3
"""Keep new client traffic blocked until cascade boot routing is ready."""
import ipaddress
import json
import subprocess
import sys

PRIORITY=9999

def command(args):
    return subprocess.run(args,check=True,capture_output=True,text=True,timeout=15).stdout

def present(network):
    data=json.loads(command(['ip','-j','-4','rule','show']))
    if not isinstance(data,list):raise ValueError('Invalid policy rules')
    found=[{k:v for k,v in row.items() if k!='priority'} for row in data if row.get('priority')==PRIORITY]
    desired={'src':str(network.network_address),'srclen':network.prefixlen,'action':'unreachable'}
    if network.prefixlen==32:desired.pop('srclen')
    if not found:return False
    if len(found)!=1 or found[0]!=desired:raise ValueError('Guard priority already in use')
    return True

def change(action, raw_network):
    net=ipaddress.IPv4Network(raw_network,strict=True)
    if not net.is_private or net.prefixlen<16:raise ValueError('Invalid client subnet')
    exists=present(net)
    if action=='ensure' and not exists:
        command(['ip','-4','rule','add','priority',str(PRIORITY),'from',str(net),'unreachable'])
        if not present(net):raise ValueError('Could not install guard')
    elif action=='release' and exists:
        command(['ip','-4','rule','del','priority',str(PRIORITY),'from',str(net),'unreachable'])
        if present(net):raise ValueError('Could not remove guard')
    elif action not in ('ensure','release'):raise ValueError('Invalid action')

if __name__=='__main__':
    try:
        if len(sys.argv)!=3:raise ValueError('Invalid arguments')
        change(sys.argv[1],sys.argv[2])
    except (ValueError,OSError,subprocess.SubprocessError):
        print('Boot guard failed; inspect policy routing',file=sys.stderr)
        sys.exit(1)
