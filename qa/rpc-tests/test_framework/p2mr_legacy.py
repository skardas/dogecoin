"""Legacy P2MR test encoder. Independent of the C++ decoder."""
from hashlib import sha256
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from .script import CScript


# Frozen domain IDs, hashed once in the original 46-byte profile.
def legacy_leaf(inner):
    domain = bytes.fromhex("c0e750b5839b603d85264180f09327651b553283867f9cd80b4f5a3fee0e71d5")
    return sha256(domain * 2 + inner).digest()


def legacy_spend(digest):
    domain = bytes.fromhex("a82db6d5156c6b4e4afe3e947663d5e8897098ab05a0e813426152310327efe3")
    return sha256(domain * 2 + digest).digest()


class P521Key:
    """Disposable regtest ECDSA key for the extended legacy template only."""
    suite = 0x52
    order = int("1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                "fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409", 16)

    def __init__(self):
        self.sk = ec.generate_private_key(ec.SECP521R1(), default_backend())
        self.pk = self.sk.public_key().public_bytes(serialization.Encoding.X962,
                                                   serialization.PublicFormat.CompressedPoint)

    def sign(self, msg):
        assert len(msg) == 32
        r, s = utils.decode_dss_signature(self.sk.sign(msg, ec.ECDSA(hashes.SHA512())))
        return r.to_bytes(66, "big") + min(s, self.order - s).to_bytes(66, "big")


def output(root):
    return b"\x20" + root + b"\xb9\x75" + b"\x6d" * 9 + b"\x75" + b"\x51"


def envelope(payload):
    slots = 19
    chunks = [payload[i:i+520] for i in range(0, len(payload), 520)]
    assert len(chunks) <= slots
    def minimal(chunk):
        if len(chunk) == 1 and 1 <= chunk[0] <= 16:
            return bytes([0x50 + chunk[0]])
        if chunk == b"\x81":
            return b"\x4f"
        return bytes(CScript([chunk]))
    return b"".join(minimal(c) for c in chunks) + bytes(slots - len(chunks))
