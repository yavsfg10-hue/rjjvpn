"""SSH transport. Secrets are never put in command-line arguments or saved."""
import base64
import getpass
import io
import os
import shlex
import socket
import time
import uuid
from pathlib import Path

class RemoteError(RuntimeError):
    pass

class Remote:
    def __init__(self, host, port, username, password, known_hosts, approve_key=input):
        self.host, self.port, self.username = host, port, username
        self.password = password
        self.known_hosts = Path(known_hosts)
        self.approve_key = approve_key
        self.client = None

    def connect(self):
        import paramiko
        owner = self
        class ConfirmHostKey(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):
                import hashlib
                fingerprint = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')
                print(f'\nSSH {hostname}: {key.get_name()} SHA256:{fingerprint}')
                print('Сверьте отпечаток с панелью VPS. Смена уже известного ключа запрещена.')
                if owner.approve_key('Доверять этому ключу? Введите yes: ').strip() != 'yes':
                    raise RemoteError('SSH host key was not accepted')
                client.get_host_keys().add(hostname, key.get_name(), key)
                client.save_host_keys(str(owner.known_hosts))
        self.close()
        client = paramiko.SSHClient()
        if self.known_hosts.exists():
            client.load_host_keys(str(self.known_hosts))
        client.set_missing_host_key_policy(ConfirmHostKey())
        client.connect(self.host, port=self.port, username=self.username, password=self.password,
                       allow_agent=False, look_for_keys=False, timeout=20, auth_timeout=30, banner_timeout=30)
        client.get_transport().set_keepalive(20)
        self.client = client
        return self

    def close(self):
        if self.client:
            self.client.close()
            self.client = None

    def shell(self, script, root=True, timeout=120, check=True):
        if self.client is None:
            self.connect()
        sudo = root and self.username != 'root'
        script = 'umask 077\nexport PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n' + script + '\n'
        command = ('sudo -S -p "" /bin/bash -se -c ' + shlex.quote(script)) if sudo else '/bin/bash -se'
        stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)
        if sudo:
            stdin.write(self.password + '\n')
        else:
            stdin.write(script)
        stdin.flush()
        stdin.channel.shutdown_write()
        channel = stdout.channel
        out, err = bytearray(), bytearray()
        deadline = time.monotonic() + timeout
        while True:
            if channel.recv_ready():
                out.extend(channel.recv(65536))
            if channel.recv_stderr_ready():
                err.extend(channel.recv_stderr(65536))
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                break
            if time.monotonic() >= deadline:
                channel.close()
                raise RemoteError('Remote operation timed out; no credentials were logged')
            if len(out) + len(err) > 8 * 1024 * 1024:
                channel.close()
                raise RemoteError('Unexpectedly large remote output')
            time.sleep(.03)
        code = channel.recv_exit_status()
        if code and check:
            # A failed command may emit generated keys. Never echo its raw output.
            raise RemoteError(f'Операция на {self.host} завершилась с кодом {code}. '
                              'Подробности на сервере: /root/cascade-setup/*.log; не публикуйте ключи из журналов.')
        return code, out.decode('utf-8', 'replace'), err.decode('utf-8', 'replace')

    def upload(self, data, destination, mode=0o600):
        """SFTP to a private user temp file; privileged atomic install afterwards."""
        if self.client is None:
            self.connect()
        token = uuid.uuid4().hex
        _, temp, _ = self.shell('umask 077\nmktemp -d "$HOME/.cascade-upload.XXXXXXXX"', root=False)
        directory = temp.strip()
        source = directory + '/' + token
        try:
            with self.client.open_sftp() as sftp:
                with sftp.file(source, 'wb') as handle:
                    handle.write(data)
                sftp.chmod(source, 0o600)
            parent = str(Path(destination).parent).replace('\\', '/')
            staged = destination + '.upload-' + token
            self.shell(f'if [ ! -d {shlex.quote(parent)} ]; then install -d -m 700 {shlex.quote(parent)}; fi\n'
                       f'install -m {mode:o} {shlex.quote(source)} {shlex.quote(staged)}\n'
                       f'mv -f -- {shlex.quote(staged)} {shlex.quote(destination)}')
        finally:
            self.shell(f'rm -f -- {shlex.quote(source)}\nrmdir -- {shlex.quote(directory)}', root=False, check=False)

    def read(self, path):
        _, encoded, _ = self.shell('base64 -w0 -- ' + shlex.quote(path))
        return base64.b64decode(encoded)

    def worker(self, action, **kwargs):
        import json
        request = base64.b64encode(json.dumps({'action': action, **kwargs}).encode()).decode()
        _, out, _ = self.shell('python3 /root/cascade-setup/worker.py ' + request, timeout=180)
        return json.loads(out)

    def wait_reconnect(self, timeout=900):
        import paramiko
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                self.connect()
                return
            except (paramiko.BadHostKeyException, paramiko.AuthenticationException):
                raise
            except (OSError, EOFError, paramiko.SSHException):
                time.sleep(5)
        raise RemoteError('Сервер не вернулся по SSH. Проверьте консоль хостинга и запустите --resume.')
