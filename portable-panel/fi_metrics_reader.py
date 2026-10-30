#!/usr/bin/env python3
"""Read-only Linux system counters; suitable for a restricted SSH command."""
import json
import os
import shutil
from pathlib import Path

def collect():
    cpu = [int(x) for x in Path('/proc/stat').read_text().splitlines()[0].split()[1:9]]
    data = {}
    for line in Path('/proc/meminfo').read_text().splitlines():
        key, value = line.split(':', 1)
        data[key] = int(value.split()[0]) * 1024
    disk = shutil.disk_usage('/')
    return {'cpu_total': sum(cpu), 'cpu_idle': cpu[3] + cpu[4],
            'memory_total': data['MemTotal'], 'memory_used': data['MemTotal'] - data['MemAvailable'],
            'swap_total': data['SwapTotal'], 'swap_used': data['SwapTotal'] - data['SwapFree'],
            'disk_total': disk.total, 'disk_used': disk.used}

if __name__ == '__main__':
    print(json.dumps(collect(), separators=(',', ':')))
