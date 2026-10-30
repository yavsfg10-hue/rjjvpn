"""Durable journal and protected profile snapshots for delete transactions.

All calls must be made while holding the common VPN manager lock. Intended for
Linux only. Not registered with the production panel or command-line manager.
"""
import hashlib
import json
import os
import pathlib
import re
import secrets
import sqlite3
import stat
from contextlib import closing


def _protected_dir(path):
    path = pathlib.Path(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('Unsafe protected directory')
    return path


def _read_file(path, max_size=4 * 1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_size > max_size:
            raise ValueError('Unsafe profile file')
        with os.fdopen(fd, 'rb') as stream:
            fd = -1
            return stream.read()
    finally:
        if fd != -1: os.close(fd)


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def _write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data); stream.flush(); os.fsync(stream.fileno())
    _sync_dir(path.parent)


def _hash(data): return hashlib.sha256(data).hexdigest()


class DeletionJournal:
    def __init__(self, path):
        self.path = str(path)
        with self._connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS deletion_operations (id TEXT PRIMARY KEY, public_key TEXT NOT NULL, address TEXT NOT NULL, before_hash TEXT NOT NULL, after_hash TEXT NOT NULL, backup_path TEXT NOT NULL, profile_token TEXT NOT NULL, phase TEXT NOT NULL)')

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute('PRAGMA synchronous=FULL')
        return closing(db)

    def unfinished(self):
        with self._connect() as db:
            db.row_factory = sqlite3.Row
            rows = [dict(row) for row in db.execute("SELECT * FROM deletion_operations WHERE phase NOT IN ('complete', 'rolled_back')")]
        for row in rows: row['kind'] = 'delete'
        return rows

    def begin(self, entry):
        fields = ('id', 'public_key', 'address', 'before_hash', 'after_hash', 'backup_path', 'profile_token', 'phase')
        if entry.get('kind') != 'delete' or entry.get('phase') != 'prepared' or any(not entry.get(key) for key in fields):
            raise ValueError('Invalid operation')
        with self._connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute("SELECT 1 FROM deletion_operations WHERE phase NOT IN ('complete','rolled_back') LIMIT 1").fetchone():
                db.execute('ROLLBACK'); raise ValueError('Pending deletion requires recovery')
            db.execute('INSERT INTO deletion_operations VALUES (?,?,?,?,?,?,?,?)', tuple(entry[key] for key in fields))
            db.execute('COMMIT')

    def advance(self, identity, expected, target):
        if (expected, target) not in {('prepared', 'config'), ('config', 'live'), ('live', 'archived'), ('archived', 'complete')}:
            raise ValueError('Invalid phase transition')
        with self._connect() as db:
            if db.execute('UPDATE deletion_operations SET phase=? WHERE id=? AND phase=?', (target, identity, expected)).rowcount != 1:
                raise ValueError('Operation phase changed')

    def mark_rolled_back(self, identity):
        with self._connect() as db:
            if db.execute("UPDATE deletion_operations SET phase='rolled_back' WHERE id=? AND phase NOT IN ('complete','rolled_back')", (identity,)).rowcount != 1:
                raise ValueError('No pending operation')


class FileProfiles:
    """Keep protected copies and unlink only files proven to match the snapshot."""
    def __init__(self, clients, archive_root, name, expected_key, expected_ip):
        self.clients = _protected_dir(clients)
        self.meta = _protected_dir(self.clients / '.managed')
        self.archive_root = _protected_dir(archive_root)
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,31}', name): raise ValueError('Invalid client')
        self.name, self.expected_key, self.expected_ip = name, expected_key, expected_ip

    def _paths(self):
        paths = {'conf': self.clients / (self.name + '.conf'),
                 'pub': self.meta / (self.name + '.pub'),
                 'ip': self.meta / (self.name + '.ip')}
        png = self.clients / (self.name + '.png')
        if png.exists() or png.is_symlink(): paths['png'] = png
        return paths

    def _manifest(self, token):
        if not re.fullmatch(r'[0-9a-f]{32}', token): raise ValueError('Invalid snapshot token')
        folder = self.archive_root / token
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077: raise ValueError('Unsafe snapshot')
        manifest = json.loads(_read_file(folder / 'manifest.json').decode('utf-8'))
        if manifest.get('name') != self.name or set(manifest.get('files', {})) not in ({'conf','pub','ip'}, {'conf','pub','ip','png'}):
            raise ValueError('Unexpected snapshot manifest')
        if any(not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value) for value in manifest['files'].values()):
            raise ValueError('Unexpected snapshot digest')
        return folder, manifest['files']

    def _path(self, kind):
        if kind not in ('conf', 'png', 'pub', 'ip'): raise ValueError('Invalid profile kind')
        return (self.meta if kind in ('pub','ip') else self.clients) / (self.name + '.' + kind)

    def prepare(self, operation_id, key, address):
        if key != self.expected_key or address != self.expected_ip + '/32': raise ValueError('Metadata changed')
        paths = self._paths()
        contents = {kind: _read_file(path) for kind, path in paths.items()}
        if contents['pub'].decode('ascii').strip() != key or contents['ip'].decode('ascii').strip() != self.expected_ip:
            raise ValueError('Metadata changed')
        token = secrets.token_hex(16)
        folder = self.archive_root / token
        folder.mkdir(mode=0o700); _sync_dir(self.archive_root)
        manifest = {'name': self.name, 'files': {kind: _hash(data) for kind, data in contents.items()}}
        for kind, data in contents.items(): _write_new(folder / kind, data)
        _write_new(folder / 'manifest.json', json.dumps(manifest, sort_keys=True).encode('utf-8'))
        return token

    def can_restore(self, token):
        try:
            folder, entries = self._manifest(token)
            for kind, expected in entries.items():
                if _hash(_read_file(folder / kind)) != expected: return False
                path = self._path(kind)
                if (path.exists() or path.is_symlink()) and _hash(_read_file(path)) != expected: return False
            return True
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            return False

    def archive(self, token):
        if not self.can_restore(token): raise ValueError('Profile conflict')
        _, entries = self._manifest(token)
        for kind, expected in entries.items():
            path = self._path(kind)
            if not path.exists() or _hash(_read_file(path)) != expected: raise ValueError('Profile changed')
            os.unlink(path); _sync_dir(path.parent)

    def restore(self, token):
        if not self.can_restore(token): raise ValueError('Profile conflict')
        folder, entries = self._manifest(token)
        for kind in entries:
            path = self._path(kind)
            if not path.exists(): _write_new(path, _read_file(folder / kind))

    def restored(self, token):
        if not self.can_restore(token): return False
        _, entries = self._manifest(token)
        return all(self._path(kind).exists() for kind in entries)

    def archived(self, token):
        if not self.can_restore(token): return False
        _, entries = self._manifest(token)
        return all(not self._path(kind).exists() and not self._path(kind).is_symlink() for kind in entries)
