"""Opt-in bridge to the legacy manager; never logs command output."""
import pathlib
import re
import subprocess
from safe_delete_storage import _read_file


class LegacyDeletionProxy:
    def __init__(self, clients='/root/vpn-clients', cli='/root/vpn-manager.sh'):
        self.clients, self.cli = pathlib.Path(clients), pathlib.Path(cli)

    def _name_for_key(self, key):
        meta = self.clients / '.managed'
        matches = []
        for path in meta.glob('*.pub'):
            name = path.stem
            if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,31}', name): continue
            try:
                value = _read_file(path, 1024).decode('ascii').strip()
                if value == key: matches.append(name)
            except (OSError, UnicodeError, ValueError):
                continue
        return matches[0] if len(matches) == 1 else None

    def can_delete(self, key):
        return bool(self._name_for_key(key))

    def delete(self, key):
        name = self._name_for_key(key)
        if name is None: return False
        try:
            result = subprocess.run(['bash', str(self.cli), 'remove-safe', name], capture_output=True, timeout=60, check=False)
            return result.returncode == 0 and result.stdout.strip() == b'DELETE_OK'
        except (OSError, subprocess.SubprocessError):
            return False
