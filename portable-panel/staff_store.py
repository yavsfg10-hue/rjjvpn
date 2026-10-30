"""Employee names and peer associations; never changes VPN configuration."""
import base64
import binascii
import sqlite3
import unicodedata
import uuid
from contextlib import closing


def validate_name(value):
    name = unicodedata.normalize('NFC', value).strip()
    if not 1 <= len(name) <= 80 or any(unicodedata.category(c).startswith('C') for c in name):
        raise ValueError('Имя должно содержать от 1 до 80 символов без управляющих знаков')
    return name


def validate_key(key):
    try:
        raw = base64.b64decode(key.encode('ascii'), validate=True)
        if len(raw) != 32 or base64.b64encode(raw).decode('ascii') != key:
            raise ValueError()
    except (UnicodeError, ValueError, binascii.Error):
        raise ValueError('Некорректный идентификатор устройства') from None
    return key


class StaffStore:
    def __init__(self, path):
        self.path = str(path)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.execute('PRAGMA foreign_keys = ON')
        return db

    def initialize(self):
        with closing(self.connect()) as db, db:
            db.execute('CREATE TABLE IF NOT EXISTS staff (id TEXT PRIMARY KEY, name TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS staff_devices (public_key TEXT PRIMARY KEY, staff_id TEXT NOT NULL REFERENCES staff(id) ON DELETE RESTRICT)')

    def list(self):
        with closing(self.connect()) as db:
            people = [{'id': row[0], 'name': row[1]} for row in db.execute('SELECT id, name FROM staff ORDER BY name COLLATE NOCASE, id')]
            devices = {row[0]: row[1] for row in db.execute('SELECT public_key, staff_id FROM staff_devices')}
        return {'staff': people, 'devices': devices}

    def create(self, name):
        name, identity = validate_name(name), uuid.uuid4().hex
        with closing(self.connect()) as db, db:
            db.execute('INSERT INTO staff (id, name) VALUES (?, ?)', (identity, name))
        return {'id': identity, 'name': name}

    def rename(self, identity, name):
        name = validate_name(name)
        with closing(self.connect()) as db, db:
            if db.execute('UPDATE staff SET name=? WHERE id=?', (name, identity)).rowcount != 1:
                raise ValueError('Сотрудник не найден')

    def delete(self, identity):
        with closing(self.connect()) as db, db:
            try:
                if db.execute('DELETE FROM staff WHERE id=?', (identity,)).rowcount != 1:
                    raise ValueError('Сотрудник не найден')
            except sqlite3.IntegrityError:
                raise ValueError('Сначала отвяжите устройства от сотрудника') from None

    def assign(self, key, identity):
        validate_key(key)
        with closing(self.connect()) as db, db:
            if identity:
                if not db.execute('SELECT 1 FROM staff WHERE id=?', (identity,)).fetchone():
                    raise ValueError('Сотрудник не найден')
                db.execute('INSERT INTO staff_devices(public_key, staff_id) VALUES (?, ?) ON CONFLICT(public_key) DO UPDATE SET staff_id=excluded.staff_id', (key, identity))
            else:
                db.execute('DELETE FROM staff_devices WHERE public_key=?', (key,))
