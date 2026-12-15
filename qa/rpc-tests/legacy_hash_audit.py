"""Test-only SHRINCS spend reconstruction using hashlib, integer digits and a
stream of authentication nodes. No imports from the signer or its reference.
This is a cross-check within the project, not an independent security audit.
"""
from hashlib import sha256
from struct import pack


def h(data):
    return sha256(data).digest()


def digits(data):
    return [int(c, 16) for c in data.hex()]


def verify(pk, msg, signature):
    if len(pk) != 48 or len(msg) != 32 or not signature:
        return False
    seed, sl, sf = pk[:16], pk[16:32], pk[32:]
    height = signature[0]
    depth = 255 - height
    width = min(8, (depth + 7) // 8)
    size = 5777 if depth == 0 else 17 + width + 2 + 512 + 16 * depth
    if len(signature) != size:
        return False
    context = b"dogecoin/p2mr/v1"
    prefix = bytes((0, len(context))) + context
    nonce = signature[1:17] + seed
    pad = seed + bytes(48)

    def compress(layer, tree, kind, kp, a, b, data):
        return h(pad + pack(">BQBIII", layer, tree, kind, kp, a, b) + data)[:16]

    def climb(value, pos, levels, hash_pair):
        for step in range(1, levels + 1):
            sibling = next(parts)
            pair = sibling + value if pos & 1 else value + sibling
            pos //= 2
            value = hash_pair(step, pos, pair)
        return value

    def chains(starts, layer, tree, kind, kp):
        tips = bytearray()
        for i, start in enumerate(starts):
            value = next(parts)
            for j in range(start, 15):
                value = compress(layer, tree, kind, kp, i, j, value)
            tips.extend(value)
        return compress(layer, tree, kind + 1, kp, 0, 0, tips)

    if depth:
        index = int.from_bytes(signature[17:17 + width], "big")
        if index >= 1 << depth:
            return False
        loc = pack(">BQ", height, index)
        md = h(nonce + h(nonce + sf + loc + prefix + sl + msg) + loc)
        counter = signature[17 + width:19 + width]
        starts = digits(h(pad + loc + bytes([22]) + md + bytes(8) + counter)[:16])
        if sum(starts) != 240:
            return False
        parts = iter(signature[i:i + 16] for i in range(19 + width, size, 16))
        leaf = chains(starts, height, index, 16, 0)
        root = climb(leaf, index, depth,
                     lambda step, pos, pair: compress(height + step, pos, 18, 0, 0, 0, pair))
        return root == sf and next(parts, None) is None

    md = h(nonce + h(nonce + sl + prefix + sf + msg) + bytes(4))
    tree = int.from_bytes(md[17:22], "big") & ((1 << 36) - 1)
    leaf = int.from_bytes(md[22:24], "big") & 511
    bits = int.from_bytes(md[:17], "big")
    parts = iter(signature[i:i + 16] for i in range(17, size, 16))
    roots = bytearray()
    for group in range(10):
        index = group * 8192 + ((bits >> (123 - 13 * group)) & 8191)
        start = compress(0, tree, 3, leaf, 0, index, next(parts))
        roots.extend(climb(start, index, 13,
                           lambda step, pos, pair: compress(0, tree, 3, leaf, step, pos, pair)))
    node = compress(0, tree, 4, leaf, 0, 0, roots)
    for layer in range(5):
        starts = digits(node)
        starts.extend(int(c, 16) for c in format(480 - sum(starts), "03x"))
        node = chains(starts, layer, tree, 0, leaf)
        node = climb(node, leaf, 9,
                     lambda step, pos, pair: compress(layer, tree, 2, 0, step, pos, pair))
        tree, leaf = divmod(tree, 512)
    return node == sl and next(parts, None) is None
