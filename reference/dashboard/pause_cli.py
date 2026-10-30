#!/usr/bin/env python3
"""Single-client pause CLI. Holds the same lock as the existing manager."""
import argparse
import fcntl
import os
import pathlib
import sys
from pause_runtime import run_switch, recover_pending
from pause_store import SwitchStore
from safe_delete_runtime import check_no_pending

STATE=pathlib.Path('/root/rjjvpn-dashboard')
SERVER='/etc/amnezia/amneziawg/awg0.conf'
CLIENTS='/root/vpn-clients'
CONFIGS='/etc/amnezia/amneziawg'
DB=STATE/'pause'/'state.sqlite3'

def main():
 parser=argparse.ArgumentParser()
 group=parser.add_mutually_exclusive_group(required=True)
 group.add_argument('--check',action='store_true')
 group.add_argument('--recover',action='store_true')
 group.add_argument('--pause',metavar='PUBLIC_KEY')
 group.add_argument('--resume',metavar='PUBLIC_KEY')
 args=parser.parse_args()
 if args.check:
  # Called by vpn-manager.sh while it holds /run/vpn-manager.lock.
  if DB.is_symlink(): raise ValueError('Unsafe pause state')
  if DB.exists() and SwitchStore(DB).pending(): raise ValueError('Pending switch requires recovery')
  return
 fd=os.open('/run/vpn-manager.lock',os.O_CREAT|os.O_RDWR|getattr(os,'O_NOFOLLOW',0),0o600)
 try:
  fcntl.flock(fd,fcntl.LOCK_EX)
  if args.recover: recover_pending(STATE,SERVER)
  else: run_switch('pause' if args.pause else 'resume',args.pause or args.resume,CLIENTS,CONFIGS,STATE,SERVER)
  print('SWITCH_OK')
 finally: os.close(fd)

if __name__=='__main__':
 try: main()
 except Exception:
  print('Операция не подтверждена. Проверьте состояние и журнал, не повторяя вслепую.',file=sys.stderr)
  raise SystemExit(1)
