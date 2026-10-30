"""Generate a client profile from verified local snapshots, without I/O."""
import ipaddress
from peer_model import ConfigError, FIELD, SECTION, validate_key

OBFUSCATION = {'jc','jmin','jmax','s1','s2','s3','s4','h1','h2','h3','h4','i1','i2','i3','i4','i5'}
INTERFACE_FIELDS = OBFUSCATION | {'privatekey','address','dns','mtu'}
PEER_FIELDS = {'publickey','endpoint','allowedips','persistentkeepalive'}

def sections(text):
    result = {}; current = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(('#',';')): continue
        section = SECTION.match(stripped)
        if section:
            current = section.group(1).lower()
            if current in result: raise ConfigError('Duplicate section')
            result[current] = {}
            continue
        field = FIELD.match(stripped)
        if not current or not field: raise ConfigError('Malformed profile')
        key, value = field.group(1).strip().lower(), field.group(2).strip()
        if key in result[current]: raise ConfigError('Duplicate profile field')
        result[current][key] = value
    return result

def build_client(template, server_config, private_key, address, server_public_key, endpoint):
    """Replace only an individual's key/address after validating template values."""
    validate_key(private_key); validate_key(server_public_key)
    try:
        client_address = ipaddress.ip_interface(address)
        if client_address.version != 4 or client_address.network.prefixlen != 32: raise ValueError()
    except ValueError:
        raise ConfigError('Client address must be IPv4 /32') from None
    client = sections(template)
    if set(client) != {'interface', 'peer'}: raise ConfigError('Expected one interface and one peer')
    interface, peer = client['interface'], client['peer']
    if set(interface)-INTERFACE_FIELDS or set(peer)-PEER_FIELDS:
        raise ConfigError('Unsupported profile fields require manual review')
    if not {'privatekey','address'} <= set(interface) or not {'publickey','endpoint','allowedips'} <= set(peer):
        raise ConfigError('Missing profile fields')
    if peer['publickey'] != server_public_key or peer['endpoint'] != endpoint:
        raise ConfigError('Client template does not match server identity')
    # Server may have multiple peer blocks; only inspect its Interface block.
    interface_text = []
    for line in server_config.splitlines():
        match = SECTION.match(line.strip())
        if match and match.group(1).lower() == 'peer': break
        interface_text.append(line)
    server = sections('\n'.join(interface_text))
    if set(server) != {'interface'}: raise ConfigError('Invalid server interface')
    server_ob = {k:v for k,v in server['interface'].items() if k in OBFUSCATION}
    client_ob = {k:v for k,v in interface.items() if k in OBFUSCATION}
    required = {'jc','jmin','jmax','s1','s2','h1','h2','h3','h4'}
    if not required <= set(server_ob) or server_ob != client_ob:
        raise ConfigError('Obfuscation parameters do not match')
    output = []; section = ''
    for line in template.splitlines():
        if line.lstrip().startswith(('#',';')):
            continue
        match = SECTION.match(line.strip())
        if match: section = match.group(1).lower()
        field = FIELD.match(line.strip())
        if section == 'interface' and field:
            key = field.group(1).strip().lower()
            if key == 'privatekey': line = 'PrivateKey = ' + private_key
            elif key == 'address': line = 'Address = ' + str(client_address)
        output.append(line)
    return '\n'.join(output) + '\n'
