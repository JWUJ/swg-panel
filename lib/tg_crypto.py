#!/usr/bin/env python3
"""
lib/tg_crypto.py — Pure-Python stdlib cryptography helpers for Telegram integration.

Zero external dependencies:
  - gen_x25519_keypair(): RFC 7748 Curve25519 keypair (base64-encoded 32-byte keys).
  - aes_gcm_encrypt() / aes_gcm_decrypt(): NIST SP 800-38D AES-256-GCM matching WebCrypto
    (base64(12-byte IV || ciphertext || 16-byte GCM tag)) for subs/blobs/<uid>.json.
  - verify_tg_init_data(): Telegram Mini App WebApp.initData HMAC-SHA256 verification.
"""

import base64
import hashlib
import hmac
import json
import os
import time
import urllib.parse

# ── RFC 7748 X25519 (Curve25519) ──────────────────────────────────────────────────────────────────────────────────────

_P25519 = (1 << 255) - 19
_A24 = 121665


def _x25519_clamp(k_bytes):
    b = bytearray(k_bytes)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return bytes(b)


def x25519(k_bytes, u_bytes=None):
    """RFC 7748 scalar multiplication on Curve25519. Defaults to basepoint u=9."""
    k = int.from_bytes(_x25519_clamp(k_bytes), "little")
    u = 9 if u_bytes is None else (int.from_bytes(u_bytes, "little") & ((1 << 255) - 1))
    x_1 = u
    x_2, z_2 = 1, 0
    x_3, z_3 = u, 1
    swap = 0
    p = _P25519
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t
        A = (x_2 + z_2) % p
        AA = (A * A) % p
        B = (x_2 - z_2) % p
        BB = (B * B) % p
        E = (AA - BB) % p
        C = (x_3 + z_3) % p
        D = (x_3 - z_3) % p
        DA = (D * A) % p
        CB = (C * B) % p
        x_3 = pow((DA + CB) % p, 2, p)
        z_3 = (x_1 * pow((DA - CB) % p, 2, p)) % p
        x_2 = (AA * BB) % p
        z_2 = (E * (AA + _A24 * E)) % p
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    res = (x_2 * pow(z_2, p - 2, p)) % p
    return res.to_bytes(32, "little")


def gen_x25519_keypair():
    """Return (privkey_b64, pubkey_b64) for WireGuard / AmneziaWG."""
    priv = _x25519_clamp(os.urandom(32))
    pub = x25519(priv)
    return base64.b64encode(priv).decode("ascii"), base64.b64encode(pub).decode("ascii")


# ── Pure-Python AES-256 + GCM (NIST FIPS 197 + SP 800-38D) ────────────────────────────────────────────────────────────

_SBOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40)


def _xtime(a):
    return ((a << 1) ^ 0x1b) & 0xff if (a & 0x80) else (a << 1)


def _aes256_expand_key(key):
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    w = list(key)
    for i in range(8, 60):
        t = w[(i - 1) * 4: i * 4]
        if i % 8 == 0:
            t = [_SBOX[t[1]] ^ _RCON[i // 8 - 1], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        elif i % 8 == 4:
            t = [_SBOX[x] for x in t]
        prev = w[(i - 8) * 4: (i - 7) * 4]
        w.extend(prev[j] ^ t[j] for j in range(4))
    return [bytes(w[r * 16: (r + 1) * 16]) for r in range(15)]


def _aes256_encrypt_block(rk, block):
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for rnd in range(1, 15):
        s = [_SBOX[x] for x in s]
        # ShiftRows (column-major state)
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if rnd < 14:
            ns = []
            for c in range(0, 16, 4):
                a, b, d, e = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a ^ b ^ d ^ e
                ns.extend((
                    a ^ t ^ _xtime(a ^ b),
                    b ^ t ^ _xtime(b ^ d),
                    d ^ t ^ _xtime(d ^ e),
                    e ^ t ^ _xtime(e ^ a),
                ))
            s = ns
        k = rk[rnd]
        s = [s[i] ^ k[i] for i in range(16)]
    return bytes(s)


def _ghash_mul(x, y):
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= 0xe1000000000000000000000000000000
    return z


def _ghash(h_int, aad, ct):
    y = 0
    for data in (aad, ct):
        for i in range(0, len(data), 16):
            blk = data[i:i + 16]
            if len(blk) < 16:
                blk = blk + b"\x00" * (16 - len(blk))
            y = _ghash_mul(y ^ int.from_bytes(blk, "big"), h_int)
    lengths = ((len(aad) * 8) << 64) | (len(ct) * 8)
    y = _ghash_mul(y ^ lengths, h_int)
    return y.to_bytes(16, "big")


def _gcm_gctr(rk, icb, data):
    out = bytearray()
    cb = bytearray(icb)
    for i in range(0, len(data), 16):
        ks = _aes256_encrypt_block(rk, bytes(cb))
        chunk = data[i:i + 16]
        out.extend(chunk[j] ^ ks[j] for j in range(len(chunk)))
        # inc32
        ctr = (int.from_bytes(cb[12:16], "big") + 1) & 0xffffffff
        cb[12:16] = ctr.to_bytes(4, "big")
    return bytes(out)


def aes_gcm_encrypt(key_32b, plaintext, aad=b""):
    """Encrypt plaintext with AES-256-GCM; returns base64(12-byte IV || ct || 16-byte tag)."""
    rk = _aes256_expand_key(key_32b)
    h_int = int.from_bytes(_aes256_encrypt_block(rk, b"\x00" * 16), "big")
    iv = os.urandom(12)
    j0 = iv + b"\x00\x00\x00\x01"
    icb = bytearray(j0)
    icb[12:16] = ((int.from_bytes(j0[12:16], "big") + 1) & 0xffffffff).to_bytes(4, "big")
    ct = _gcm_gctr(rk, bytes(icb), plaintext)
    s = _ghash(h_int, aad, ct)
    t0 = _aes256_encrypt_block(rk, j0)
    tag = bytes(s[i] ^ t0[i] for i in range(16))
    return base64.b64encode(iv + ct + tag).decode("ascii")


def aes_gcm_decrypt(key_32b, b64_blob, aad=b""):
    """Decrypt base64(12-byte IV || ct || 16-byte tag). Raises ValueError on auth failure."""
    raw = base64.b64decode(b64_blob)
    if len(raw) < 28:
        raise ValueError("ciphertext too short")
    iv, ct, tag = raw[:12], raw[12:-16], raw[-16:]
    rk = _aes256_expand_key(key_32b)
    h_int = int.from_bytes(_aes256_encrypt_block(rk, b"\x00" * 16), "big")
    j0 = iv + b"\x00\x00\x00\x01"
    s = _ghash(h_int, aad, ct)
    t0 = _aes256_encrypt_block(rk, j0)
    expected_tag = bytes(s[i] ^ t0[i] for i in range(16))
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("AES-GCM authentication failed")
    icb = bytearray(j0)
    icb[12:16] = ((int.from_bytes(j0[12:16], "big") + 1) & 0xffffffff).to_bytes(4, "big")
    return _gcm_gctr(rk, bytes(icb), ct)


# ── Telegram WebApp initData Verification ─────────────────────────────────────────────────────────────────────────────

def verify_tg_init_data(init_data, bot_token, max_age_s=86400):
    """Verify Telegram WebApp.initData HMAC-SHA256 signature.
    Returns parsed user dict (with 'id', 'username', 'first_name', ...) if valid, else None."""
    if not init_data or not bot_token:
        return None
    try:
        pairs = urllib.parse.parse_qsl(init_data, keep_blank_values=True)
    except Exception:
        return None
    data = {}
    got_hash = ""
    for k, v in pairs:
        if k == "hash":
            got_hash = v
        else:
            data[k] = v
    if not got_hash:
        return None
    check_str = "\n".join(f"{k}={data[k]}" for k in sorted(data))
    secret_key = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
    calc_hash = hmac.new(secret_key, check_str.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calc_hash.lower(), got_hash.lower()):
        return None
    if max_age_s > 0:
        try:
            auth_date = int(data.get("auth_date") or 0)
        except (TypeError, ValueError):
            return None
        if auth_date <= 0 or (time.time() - auth_date) > max_age_s:
            return None
    try:
        user = json.loads(data.get("user") or "{}")
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(user, dict) or not isinstance(user.get("id"), int):
        return None
    return user
