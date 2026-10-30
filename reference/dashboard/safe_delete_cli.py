#!/usr/bin/env python3
"""Called by vpn-manager.sh only while it holds the shared manager lock."""
import os
import sys
from pathlib import Path
from safe_delete_runtime import check_no_pending, delete_managed_locked, recover_managed_locked

CLIENTS = Path('/root/vpn-clients')
STATE = CLIENTS / '.managed' / '.deletion'
SERVER = Path('/etc/amnezia/amneziawg/awg0.conf')


def main(args):
    os.umask(0o077)
    if os.geteuid() != 0: raise ValueError('root is required')
    if args == ['--check']:
        check_no_pending(STATE / 'delete-journal.sqlite3')
        return
    if args == ['--recover']:
        recover_managed_locked(CLIENTS, SERVER, STATE)
        print('RECOVERY_OK')
        return
    if len(args) != 2 or args[0] != '--delete': raise ValueError('Invalid command')
    delete_managed_locked(args[1], CLIENTS, SERVER, STATE)
    print('DELETE_OK')


if __name__ == '__main__':
    try: main(sys.argv[1:])
    except Exception:
        print('Deletion did not complete; check the operation journal before retrying.', file=sys.stderr)
        raise SystemExit(1)
