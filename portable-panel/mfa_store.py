"""SQLite-backed TOTP enrollment and replay protection; not yet wired to UI."""
import base64
import secrets
import sqlite3
from contextlib import closing
from totp import verify

class MfaStore:
    def __init__(self, path):
        self.path = str(path)
        with closing(self.connect()) as db:
            db.execute('CREATE TABLE IF NOT EXISTS mfa (id INTEGER PRIMARY KEY CHECK(id=1), secret TEXT, pending TEXT, last_counter INTEGER NOT NULL DEFAULT -1)')
            db.execute('INSERT OR IGNORE INTO mfa (id) VALUES (1)')

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.execute('PRAGMA secure_delete=ON')
        return db

    def status(self):
        with closing(self.connect()) as db:
            row = db.execute('SELECT secret IS NOT NULL, pending IS NOT NULL FROM mfa WHERE id=1').fetchone()
            return {'enabled': bool(row[0]), 'pending': bool(row[1])}

    def begin(self):
        secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')
        with closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT secret FROM mfa WHERE id=1').fetchone()
            if row[0] is not None:
                db.execute('ROLLBACK'); raise ValueError('MFA already enabled')
            db.execute('UPDATE mfa SET pending=? WHERE id=1', (secret,))
            db.execute('COMMIT')
        return secret

    def pending_secret(self):
        with closing(self.connect()) as db:
            return db.execute('SELECT pending FROM mfa WHERE id=1').fetchone()[0]

    def confirm(self, code, now=None):
        with closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            secret, pending = db.execute('SELECT secret,pending FROM mfa WHERE id=1').fetchone()
            counter = verify(pending, code, now=now) if pending and secret is None else None
            if counter is None:
                db.execute('ROLLBACK'); return False
            db.execute('UPDATE mfa SET secret=?,pending=NULL,last_counter=? WHERE id=1', (pending,counter))
            db.execute('COMMIT'); return True

    def consume(self, code, now=None):
        with closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            secret, last = db.execute('SELECT secret,last_counter FROM mfa WHERE id=1').fetchone()
            counter = verify(secret, code, now=now, last_counter=last) if secret else None
            if counter is None:
                db.execute('ROLLBACK'); return False
            db.execute('UPDATE mfa SET last_counter=? WHERE id=1', (counter,))
            db.execute('COMMIT'); return True

    def disable(self, code, now=None):
        with closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            secret, last = db.execute('SELECT secret,last_counter FROM mfa WHERE id=1').fetchone()
            counter = verify(secret, code, now=now, last_counter=last) if secret else None
            if counter is None:
                db.execute('ROLLBACK'); return False
            db.execute('UPDATE mfa SET secret=NULL,pending=NULL,last_counter=-1 WHERE id=1')
            db.execute('COMMIT'); return True
