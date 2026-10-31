"""Background, bounded collection from a dedicated restricted SSH account."""
import json
import subprocess
import threading
import time
import vk_notifications

LOCK = threading.Lock()
LATEST = None
PREVIOUS = None
SSH = ['/usr/bin/ssh', '-F', '/dev/null', '-o', 'BatchMode=yes',
       '-o', 'ConnectTimeout=4', '-o', 'ConnectionAttempts=1',
       '-o', 'StrictHostKeyChecking=yes', '-o', 'IdentitiesOnly=yes',
       '-o', 'UserKnownHostsFile=/root/rjjvpn-dashboard/metrics/fi_known_hosts',
       '-i', '/root/rjjvpn-dashboard/metrics/fi_metrics_key',
       'rjjmetrics@10.99.1.1']
FIELDS = ('cpu_total', 'cpu_idle', 'memory_total', 'memory_used',
          'swap_total', 'swap_used', 'disk_total', 'disk_used')

def read_remote():
    result = subprocess.run(SSH, capture_output=True, timeout=7, check=True)
    if len(result.stdout) > 4096:
        raise ValueError('Oversized response')
    raw = json.loads(result.stdout)
    for key in FIELDS:
        if type(raw.get(key)) is not int or not 0 <= raw[key] < 2**63:
            raise ValueError('Invalid counter')
    for used, total in [('cpu_idle', 'cpu_total'), ('memory_used', 'memory_total'),
                        ('swap_used', 'swap_total'), ('disk_used', 'disk_total')]:
        if raw[used] > raw[total]:
            raise ValueError('Invalid utilization')
    if not raw['memory_total'] or not raw['disk_total']:
        raise ValueError('Invalid capacity')
    return raw

def sample():
    global LATEST, PREVIOUS
    try:
        raw = read_remote()
        cpu = None
        if PREVIOUS:
            delta = raw['cpu_total'] - PREVIOUS['cpu_total']
            idle = raw['cpu_idle'] - PREVIOUS['cpu_idle']
            if delta > 0 and 0 <= idle <= delta:
                cpu = round(100 * (1 - idle / delta), 1)
        PREVIOUS = raw
        metrics = {'cpu_pct': cpu, 'memory_pct': round(100 * raw['memory_used'] / raw['memory_total'], 1),
                   'disk_pct': round(100 * raw['disk_used'] / raw['disk_total'], 1)}
        details = {key: raw[key] for key in FIELDS[2:]}
        value = {'metrics': metrics, 'details': details, 'sampled_at': int(time.time())}
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError):
        PREVIOUS = None
        value = None
    with LOCK:
        LATEST = value
    try: vk_notifications.SERVICE.observe_fi(value is not None)
    except Exception: pass

def current():
    with LOCK:
        value = LATEST
    if not value or time.time() - value['sampled_at'] > 90:
        return None
    return value

def run():
    while True:
        sample()
        time.sleep(30)
