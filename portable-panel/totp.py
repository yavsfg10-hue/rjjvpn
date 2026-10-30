"""TOTP primitives; not yet connected to authentication or enrollment."""
import base64
import binascii
import hashlib
import hmac
import struct
import time

def code_at(secret, counter, digits=6, digest='sha1'):
    if counter < 0 or digits not in (6, 8) or digest not in ('sha1','sha256','sha512'):
        raise ValueError('Invalid TOTP parameters')
    mac = hmac.new(secret, struct.pack('>Q', counter), getattr(hashlib, digest)).digest()
    offset = mac[-1] & 15
    number = (struct.unpack('>I', mac[offset:offset+4])[0] & 0x7fffffff) % (10 ** digits)
    return str(number).zfill(digits)

def verify(secret_base32, candidate, now=None, last_counter=-1, window=1):
    """Return matched counter for atomic persistence, or None for failure.

    The caller must persist and compare last_counter atomically to prevent replay.
    """
    if not isinstance(candidate, str) or len(candidate) != 6 or not candidate.isascii() or not candidate.isdigit() or window not in (0,1):
        return None
    try:
        encoded = secret_base32.strip().replace(' ', '').upper()
        secret = base64.b32decode(encoded + '=' * (-len(encoded) % 8), casefold=False)
    except (ValueError, TypeError, binascii.Error):
        return None
    if len(secret) < 20: return None
    counter = int(time.time() if now is None else now) // 30
    matches = [c for c in range(max(0, counter-window), counter+window+1) if c > last_counter and hmac.compare_digest(code_at(secret,c), candidate)]
    return max(matches) if matches else None
