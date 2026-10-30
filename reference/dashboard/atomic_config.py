"""Atomic config writes and protected backups for a future Linux adapter.

The caller is responsible for holding the cross-process management lock.
This module is not connected to the running VPN.
"""
import os
import pathlib
import secrets
import stat
import tempfile

class ConfigConflict(RuntimeError): pass

class AtomicConfig:
    def __init__(self, path, backup_dir):
        self.path = pathlib.Path(path)
        self.backup_dir = pathlib.Path(backup_dir)
        self.backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.backup_dir.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ConfigConflict('Unsafe backup directory')

    @staticmethod
    def _read(path):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_size > 4*1024*1024:
                raise ConfigConflict('Unsafe config file')
            with os.fdopen(fd, 'r', encoding='utf-8', newline='') as stream:
                fd = -1
                return stream.read()
        finally:
            if fd != -1: os.close(fd)

    def read(self): return self._read(self.path)

    def backup(self, content):
        name = 'awg0-' + secrets.token_hex(16) + '.bak'
        path = self.backup_dir / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8', newline='') as stream:
            stream.write(content); stream.flush(); os.fsync(stream.fileno())
        self._sync_dir(self.backup_dir)
        return str(path)

    def read_backup(self, path):
        candidate = pathlib.Path(path)
        if candidate.parent != self.backup_dir or candidate.name in ('', '.', '..'):
            raise ConfigConflict('Backup outside allowed directory')
        return self._read(candidate)

    @staticmethod
    def _sync_dir(path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)

    def replace_if_unchanged(self, expected, replacement):
        if self.read() != expected: raise ConfigConflict('Config changed')
        info = self.path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid(): raise ConfigConflict('Unsafe target')
        fd, name = tempfile.mkstemp(prefix='.rjjvpn-', dir=self.path.parent)
        try:
            os.fchmod(fd, stat.S_IMODE(info.st_mode))
            with os.fdopen(fd, 'w', encoding='utf-8', newline='') as stream:
                fd = -1
                stream.write(replacement); stream.flush(); os.fsync(stream.fileno())
            if self.read() != expected: raise ConfigConflict('Config changed')
            os.replace(name, self.path)
            self._sync_dir(self.path.parent)
        finally:
            if fd != -1: os.close(fd)
            if os.path.exists(name): os.unlink(name)
