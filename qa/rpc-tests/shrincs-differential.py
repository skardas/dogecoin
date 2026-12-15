#!/usr/bin/env python3
"""Compare the native verifier and the pinned Python oracle on disposable keys.
Run inside the test image after building Core. No node or network required.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from legacy_hash_audit import verify as reconstruct
from test_framework.shrincs_reference import shrincs_keygen, shrincs_sign, shrincs_verify

DRIVER = r"""
#include "script/shrincs.h"
#include <cstdio>
int main() {
    unsigned char length[2];
    while (std::fread(length, 1, 2, stdin) == 2) {
        uint256 msg;
        std::vector<unsigned char> key(48), sig(length[0] * 256 + length[1]);
        if (std::fread(key.data(), 1, 48, stdin) != 48 ||
            std::fread(msg.begin(), 1, 32, stdin) != 32 ||
            std::fread(sig.data(), 1, sig.size(), stdin) != sig.size()) return 2;
        std::putchar(VerifyShrincs(key, sig, msg) ? '1' : '0');
    }
    return std::ferror(stdin) ? 3 : 0;
}
"""


def cases():
    for shape, counters in [(bytes([1, 3]), range(8)), (bytes([0, 255]), [0, 7, 8, 62, 63, 64, 254, 255, None])]:
        seed = hashlib.sha384(b"P1 spend test-only" + shape).digest()
        sk, pk = shrincs_keygen(seed, shape)
        for counter in counters:
            msg = hashlib.sha256(shape + str(counter).encode()).digest()
            sig = shrincs_sign(msg, b"dogecoin/p2mr/v1", sk, counter, bytes(16) if counter is None else None)
            if not isinstance(sig, bytes):
                raise ValueError("reference signing failed")
            yield pk, msg, sig, True
            yield pk, msg[::-1], sig, False
            yield pk, msg, sig[:-1], False
            yield pk, msg, sig + bytes(1), False
            for offset in (0, 16, 32):
                key = bytearray(pk)
                key[offset] ^= 1
                yield bytes(key), msg, sig, False
            for offset in (0, 1, 17, len(sig) // 2, len(sig) - 1):
                corrupted = bytearray(sig)
                corrupted[offset] ^= 1
                yield pk, msg, bytes(corrupted), False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export", type=Path, help="write public test vectors as JSON Lines")
    parser.add_argument("--sanitize", action="store_true", help="instrument native verifier with ASan and UBSan")
    args = parser.parse_args()
    flags = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer", "-no-pie"] if args.sanitize else []
    src = Path(__file__).resolve().parents[2] / "src"
    with tempfile.TemporaryDirectory() as tmp:
        runner = Path(tmp) / "verify"
        subprocess.run(["g++", *flags, "-std=c++11", "-DHAVE_CONFIG_H", "-I.", "-Iconfig", "-x", "c++", "-",
                        "script/shrincs.cpp", "-x", "none", "crypto/libdogecoin_crypto.a",
                        "-o", str(runner)], cwd=src, input=DRIVER.encode(), check=True)
        data, expected, vectors = bytearray(), bytearray(), bytearray()
        for key, msg, sig, valid in cases():
            if shrincs_verify(msg, sig, b"dogecoin/p2mr/v1", key) != valid:
                raise ValueError("unexpected oracle result at case %d" % len(expected))
            if reconstruct(key, msg, sig) != valid:
                raise ValueError("hash reconstruction differs at case %d" % len(expected))
            row = dict(context="dogecoin/p2mr/v1", key=key.hex(), message=msg.hex(), signature=sig.hex(), valid=valid)
            vectors.extend((json.dumps(row, sort_keys=True) + "\n").encode())
            data.extend(len(sig).to_bytes(2, "big") + key + msg + sig)
            expected.extend(b"1" if valid else b"0")
        actual = subprocess.check_output([str(runner)], input=bytes(data))
        if actual != expected:
            raise ValueError("native and Python results differ")
        if args.export:
            with args.export.open("xb") as output:
                output.write(vectors)
        print("Corpus SHA-256", hashlib.sha256(vectors).hexdigest())
        print("SHRINCS differential: %d valid, %d invalid, all matched" %
              (actual.count(b"1"), actual.count(b"0")))


if __name__ == "__main__":
    main()
