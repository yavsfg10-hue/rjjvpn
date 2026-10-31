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
from pause_proxy import PauseProxy
import vk_notifications

CLI = '/root/vpn-manager.sh'

class ManagerHandler(dashboard.Handler):
    def do_GET(self):
        if urlsplit(self.path).path == '/api/vk/status':
            if not self.guard(): return
            try: return self.send_page(json.dumps(vk_notifications.SERVICE.status(),ensure_ascii=False),content_type='application/json; charset=utf-8')
            except Exception: return self.send_page('Не удалось получить настройки уведомлений',503)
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
            enabled = pathlib.Path(CLI).is_file()
            return self.send_page(json.dumps({'enabled': enabled, 'can_delete': getattr(self.server, 'delete_manager', None) is not None, 'can_switch': PauseProxy().available()}), content_type='application/json; charset=utf-8')
        return super().do_GET()

    def do_POST(self):
        path = urlsplit(self.path).path
        if path in ('/api/vk/settings','/api/vk/connect','/api/vk/test'):
            if not self.guard(): return
            if not self.valid_origin(): return self.send_page('Недопустимый источник',403)
            if self.headers.get('Content-Type','').split(';',1)[0] != 'application/x-www-form-urlencoded': return self.send_page('Неверный формат',415)
            try:
                size=int(self.headers.get('Content-Length','-1'))
                if not 0 <= size <= 8192: raise ValueError('Неверные данные')
                form=parse_qs(self.rfile.read(size).decode('utf-8'),keep_blank_values=True)
                if not hmac.compare_digest(form.get('csrf',[''])[0],dashboard.legacy.CSRF): return self.send_page('Неверный CSRF',403)
                if path == '/api/vk/settings':
                    value=form.get('enabled',['0'])[0]
                    if value not in ('0','1'):raise ValueError('Неверное значение переключателя')
                    vk_notifications.SERVICE.save(form.get('token',[''])[0],form.get('peer_id',[''])[0],value=='1')
                elif path == '/api/vk/connect':vk_notifications.SERVICE.enqueue('connect')
                else:vk_notifications.SERVICE.enqueue('test')
                return self.send_page(json.dumps({'ok':True}),content_type='application/json; charset=utf-8')
            except UnicodeDecodeError: return self.send_page('Неверные данные',400)
            except ValueError as error: return self.send_page(str(error) or 'Неверные данные',400)
            except Exception: return self.send_page('Операция уведомлений не выполнена',503)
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
        if path == '/api/users/switch':
            if not self.guard(): return
            if not self.valid_origin(): return self.send_page('Недопустимый источник',403)
            if self.headers.get('Content-Type','').split(';',1)[0] != 'application/x-www-form-urlencoded': return self.send_page('Неверный формат',415)
            try:
                size=int(self.headers.get('Content-Length','-1'))
                if not 0 <= size <= 2048: raise ValueError()
                form=parse_qs(self.rfile.read(size).decode('utf-8'),keep_blank_values=True)
                if not hmac.compare_digest(form.get('csrf',[''])[0],dashboard.legacy.CSRF): return self.send_page('Неверный CSRF',403)
                key=form.get('key',[''])[0];action=form.get('action',[''])[0]
                if not PauseProxy().change(key,action): return self.send_page('Переключение не подтверждено; проверьте состояние.',503)
                return self.send_page(json.dumps({'ok':True}),content_type='application/json; charset=utf-8')
            except (ValueError,UnicodeDecodeError): return self.send_page('Неверные данные',400)
        if path == '/api/users/delete':
            if not self.guard(): return
            if not self.valid_origin(): return self.send_page('Недопустимый источник', 403)
            if self.headers.get('Content-Type', '').split(';', 1)[0] != 'application/x-www-form-urlencoded':
                return self.send_page('Неверный формат', 415)
            deleter = getattr(self.server, 'delete_manager', None)
            if deleter is None: return self.send_page('Удаление пока недоступно', 503)
            try:
                size = int(self.headers.get('Content-Length', '-1'))
                if not 0 <= size <= 2048: raise ValueError()
                form = parse_qs(self.rfile.read(size).decode('utf-8'), keep_blank_values=True)
                if not hmac.compare_digest(form.get('csrf', [''])[0], dashboard.legacy.CSRF):
                    return self.send_page('Неверный CSRF', 403)
                key = form.get('key', [''])[0]
                if not deleter.can_delete(key): return self.send_page('Устройство нельзя удалить через панель', 409)
                if deleter.delete(key) is not True:
                    return self.send_page('Удаление не подтверждено. Проверьте состояние устройства', 503)
                StaffStore(dashboard.DB).assign(key, '')
                return self.send_page(json.dumps({'ok': True}), content_type='application/json; charset=utf-8')
            except (ValueError, TypeError, UnicodeDecodeError):
                return self.send_page('Неверные данные', 400)
            except Exception:
                return self.send_page('Операция не подтверждена. Проверьте состояние перед повтором', 503)
        if path != '/api/users/create':
            return super().do_POST()
        if not self.guard():
            return
        if not self.valid_origin():
            return self.send_page('Недопустимый источник', 403)
        if self.headers.get('Content-Type', '').split(';', 1)[0] != 'application/x-www-form-urlencoded':
            return self.send_page('Неверный формат', 415)
        try:
            length = int(self.headers.get('Content-Length','-1'))
            if not 0 <= length <= 2048:
                raise ValueError()
            form = parse_qs(self.rfile.read(length).decode('utf-8'), keep_blank_values=True)
            if not hmac.compare_digest(form.get('csrf', [''])[0], dashboard.legacy.CSRF):
                return self.send_page('Неверный CSRF', 403)
            name = form.get('name', [''])[0]
            if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,31}', name):
                return self.send_page('Имя: латиница, цифры, _ и -, до 32 символов', 400)
            if form.get('traffic_limit',[''])[0] or form.get('expires_on',[''])[0]:
                return self.send_page('Лимиты и сроки пока не поддерживаются', 400)
            if not pathlib.Path(CLI).is_file():
                return self.send_page('Менеджер не установлен',503)
            result = subprocess.run(['bash', CLI, 'create', name], capture_output=True, text=True, timeout=30)
            if result.returncode:
                # The legacy manager might fail after changing live state; do not auto-retry.
                return self.send_page('Создание не завершилось. Проверьте peers и журнал сервера, не повторяйте запрос', 503)
            address = re.search(r'^Адрес:\s*(10\.99\.0\.\d+)$', result.stdout, re.M)
            if not address:
                return self.send_page('Профиль создан, но ответ неоднозначен. Проверьте журнал', 503)
            return self.send_page(json.dumps({'id': name, 'address': address.group(1)}), 201, 'application/json; charset=utf-8')
        except (ValueError, UnicodeDecodeError):
            return self.send_page('Неверные данные', 400)
        except (subprocess.TimeoutExpired, OSError):
            return self.send_page('Не удалось выполнить операцию. Проверьте состояние перед повтором', 503)
