"""Build-time download of pinned upstream assets, never run on a user's VPS."""
import hashlib
import json
import pathlib
import re
import urllib.request

base = pathlib.Path(__file__).parent
assets = base / 'assets'
assets.mkdir(exist_ok=True)
root = 'https://raw.githubusercontent.com/bivlked/amneziawg-installer/v6.1.1/'
for name in ('install_amneziawg.sh', 'LICENSE', 'CASCADE.md'):
    data = urllib.request.urlopen(root + name, timeout=30).read()
    (assets / name).write_bytes(data)
guide = (assets / 'CASCADE.md').read_text(encoding='utf-8')
match = re.search(r'```bash\n(#!/bin/bash\n.*?)\n```', guide, re.S)
assert match
(assets / 'awg-routing.sh').write_bytes((match[1] + '\n').encode())
(assets / 'setup-ru-domains.sh').write_bytes((base.parent / 'setup-ru-domains.sh').read_bytes())
manifest = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in assets.iterdir() if p.is_file() and p.name != 'sha256.json'}
(assets / 'sha256.json').write_text(json.dumps(manifest, indent=2) + '\n')
print('Pinned assets:', ', '.join(manifest))
