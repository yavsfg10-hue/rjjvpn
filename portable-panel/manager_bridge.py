"""Minimal opt-in web bridge to the existing CLI; create-only, no delete."""
import hmac
import json
import pathlib
import re
import sqlite3
import subprocess
from urllib.parse import urlsplit, parse_qs
import dashboard
from staff_store import StaffStore

CLI = '/root/vpn-manager.sh'

class ManagerHandler(dashboard.Handler):
    def do_GET(self):
        if urlsplit(self.path).path == '/api/staff':
            if not self.guard(): return
            try:
                data = StaffStore(dashboard.DB).list()
            except sqlite3.Error:
                return self.send_page('Не удалось получить сотрудников', 503)
            return self.send_page(json.dumps(data, ensure_ascii=False), content_type='application/json; charset=utf-8')
        if urlsplit(self.path).path == '/api/manager/status':
            if not self.guard():
                return
            return self.send_page(json.dumps({'enabled': getattr(self.server, 'create_manager', None) is not None, 'can_delete': False}), content_type='application/json; charset=utf-8')
        return super().do_GET()

    def do_POST(self):
        path = urlsplit(self.path).path
        if path in ('/api/staff/create', '/api/staff/rename', '/api/staff/delete', '/api/staff/assign'):
            if not self.guard(): return
            if not self.valid_origin(): return self.send_page('Недопустимый источник', 403)
            if self.headers.get('Content-Type', '').split(';', 1)[0] != 'application/x-www-form-urlencoded':
                return self.send_page('Неверный формат', 415)
            try:
                size = int(self.headers.get('Content-Length', '-1'))
                if not 0 <= size <= 2048: raise ValueError('Неверные данные')
                form = parse_qs(self.rfile.read(size).decode('utf-8'), keep_blank_values=True)
                if not hmac.compare_digest(form.get('csrf', [''])[0], dashboard.legacy.CSRF):
                    return self.send_page('Неверный CSRF', 403)
                staff = StaffStore(dashboard.DB)
                identity = form.get('id', [''])[0]
                if path == '/api/staff/create':
                    result = staff.create(form.get('name', [''])[0])
                elif path == '/api/staff/rename':
                    staff.rename(identity, form.get('name', [''])[0]); result = {'ok': True}
                elif path == '/api/staff/delete':
                    staff.delete(identity); result = {'ok': True}
                else:
                    key = form.get('key', [''])[0]
                    if identity and key not in dashboard.read_peers('awg0'):
                        return self.send_page('Устройство не найдено среди активных peer', 404)
                    staff.assign(key, identity); result = {'ok': True}
                return self.send_page(json.dumps(result, ensure_ascii=False), content_type='application/json; charset=utf-8')
            except UnicodeDecodeError:
                return self.send_page('Неверные данные', 400)
            except (ValueError, TypeError) as error:
                return self.send_page(str(error) or 'Неверные данные', 400)
            except (OSError, sqlite3.Error, subprocess.SubprocessError):
                return self.send_page('Не удалось выполнить операцию', 503)
        if path == '/api/users/delete':
            if not self.guard(): return
            return self.send_page('Удаление устройств ещё не подключено', 405)
        if path == '/api/users/create':
            if not self.guard(): return
            manager = getattr(self.server, 'create_manager', None)
            if manager is None: return self.send_page('Создание устройств ещё не подключено', 405)
            if not self.valid_origin(): return self.send_page('Недопустимый источник', 403)
            if self.headers.get('Content-Type', '').split(';', 1)[0] != 'application/x-www-form-urlencoded':
                return self.send_page('Неверный формат', 415)
            try:
                size = int(self.headers.get('Content-Length', '-1'))
                if not 0 <= size <= 2048: raise ValueError()
                form = parse_qs(self.rfile.read(size).decode('utf-8'), keep_blank_values=True)
                if not hmac.compare_digest(form.get('csrf', [''])[0], dashboard.legacy.CSRF):
                    return self.send_page('Неверный CSRF', 403)
                result = manager.create(form.get('name', [''])[0])
                return self.send_page(json.dumps(result, ensure_ascii=False), 201, 'application/json; charset=utf-8')
            except (ValueError, TypeError, UnicodeDecodeError):
                return self.send_page('Неверные данные', 400)
            except Exception:
                return self.send_page('Создание не подтверждено. Проверьте состояние перед повтором', 503)
        return super().do_POST()
