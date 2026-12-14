"""Slow, variable-time QA checks on public data only. No secret or signing operations."""
import hashlib
import struct

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import ec

from .p2mr import SECP256K1_N, SPEND_CONTEXT
from .p2mr_legacy import P521Key
from .shrincs_reference import shrincs_verify


def ecdsa(suite, pk, msg, sig):
    """Affine group arithmetic. The backend supplies only the public generator."""
    if suite == 0x50:
        curve, p, a, n = ec.SECP256K1(), 2**256 - 2**32 - 977, 0, SECP256K1_N
    else:
        curve, p, a, n = ec.SECP521R1(), 2**521 - 1, -3, P521Key.order
        msg = hashlib.sha512(msg).digest()
    width = (p.bit_length() + 7) // 8
    if len(pk) != width + 1 or pk[0] not in (2, 3) or len(sig) != 2 * width:
        return False
    r, s = int.from_bytes(sig[:width], "big"), int.from_bytes(sig[width:], "big")
    if not (0 < r < n and 0 < s <= n // 2):
        return False
    g = ec.derive_private_key(1, curve, default_backend()).public_key().public_numbers()
    b = (g.y**2 - g.x**3 - a*g.x) % p
    x = int.from_bytes(pk[1:], "big")
    rhs = (x**3 + a*x + b) % p
    y = pow(rhs, (p + 1) // 4, p)
    if x >= p or y*y % p != rhs:
        return False
    if y % 2 != pk[0] % 2:
        y = p - y

    def add(left, right):
        if left is None or right is None:
            return left or right
        u, v = left
        w, z = right
        if u == w:
            if (v + z) % p == 0:
                return None
            m = (3*u*u + a) * pow(2*v, -1, p)
        else:
            m = (z - v) * pow(w - u, -1, p)
        j = (m*m - u - w) % p
        return j, (m*(u - j) - v) % p

    inv = pow(s, -1, n)
    u, v = int.from_bytes(msg, "big") * inv % n, r * inv % n
    result = None
    for bit in reversed(range(n.bit_length())):
        result = add(result, result)
        if u >> bit & 1:
            result = add(result, (g.x, g.y))
        if v >> bit & 1:
            result = add(result, (x, y))
    return result is not None and result[0] % n == r


def falcon(pk, msg, sig):
    """Falcon-padded-1024. Plain negacyclic multiplication, no liboqs or NTT."""
    q, n = 12289, 1024
    if len(pk) != 1793 or pk[0] != 10 or len(sig) != 1280 or sig[0] != 0x3a:
        return False
    bits = "".join(format(c, "08b") for c in pk[1:])
    h = [int(bits[i:i+14], 2) for i in range(0, len(bits), 14)]
    if max(h) >= q:
        return False
    bits = "".join(format(c, "08b") for c in sig[41:])
    s2 = []
    pos = 0
    for _ in range(n):
        stop = bits.find("1", pos + 8, pos + 24)
        if stop == -1:
            return False
        value = int(bits[pos+1:pos+8], 2) + 128 * (stop - pos - 8)
        if bits[pos] == "1":
            if not value:
                return False
            value = -value
        s2.append(value)
        pos = stop + 1
    if "1" in bits[pos:]:
        return False
    # Rejection sampling of unsigned big-endian 16-bit values.
    shake = hashlib.shake_256(sig[1:41] + msg)
    size = 4096
    while True:
        c = [w % q for (w,) in struct.iter_unpack(">H", shake.digest(size)) if w < 5*q]
        if len(c) >= n:
            break
        size *= 2
    product = [0] * (2*n)
    for i, v in enumerate(s2):
        for j, k in enumerate(h):
            product[i+j] += v*k
    half = q // 2
    norm = sum(v*v for v in s2)
    for i in range(n):
        v = (c[i] - product[i] + product[i+n] + half) % q - half
        norm += v*v
    return norm <= 70265242


def verify(key, msg, sig):
    if key.suite in (0x50, 0x52):
        return ecdsa(key.suite, key.pk, msg, sig)
    if key.suite == 0x53:
        return falcon(key.pk, msg, sig)
    if key.suite == 0x54:
        return shrincs_verify(msg, sig, SPEND_CONTEXT, key.pk)
    raise ValueError("unexpected legacy suite")


def negative(key, sig):
    """Preserve width and mode. High-S, changed padding or changed SHRINCS data."""
    if key.suite in (0x50, 0x52):
        order = SECP256K1_N if key.suite == 0x50 else P521Key.order
        width = len(sig) // 2
        return sig[:width] + (order - int.from_bytes(sig[width:], "big")).to_bytes(width, "big")
    return sig[:-1] + bytes([sig[-1] ^ 1])
