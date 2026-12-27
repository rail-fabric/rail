# SPDX-FileCopyrightText: 2026 Rail Contributors
# SPDX-License-Identifier: Apache-2.0
"""Offline Ed25519 inclusion-receipt verifier for Rail (Python stdlib only).

Verifies the Ed25519 COSE_Sign1 component of a single-signature or hybrid
(tag 399) inclusion receipt, the RFC 9162 Merkle inclusion proof against the
entry CBOR, and the detached root payload. ML-DSA-65 verification remains in
the Go/Rust/Node verifiers; this helper proves cross-language Ed25519 and
Merkle-root parity.
"""

from __future__ import annotations

import hashlib
import sys

P = 2**255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = (x * I) % P
    if x % 2 != 0:
        x = P - x
    return x


BY = 4 * pow(5, P - 2, P) % P
BX = _xrecover(BY)
B = (BX, BY)


def _edwards(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    x3 = (x1 * y2 + x2 * y1) * pow(1 + D * x1 * x2 * y1 * y2, P - 2, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - D * x1 * x2 * y1 * y2, P - 2, P) % P
    return (x3, y3)


def _scalarmult(p, e):
    if e == 0:
        return (0, 1)
    q = _scalarmult(p, e // 2)
    q = _edwards(q, q)
    if e & 1:
        q = _edwards(q, p)
    return q


def _decodepoint(s: bytes):
    if len(s) != 32:
        raise ValueError("point length")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    if y >= P:
        raise ValueError("point range")
    x = _xrecover(y)
    if (x & 1) != (s[31] >> 7):
        x = P - x
    p = (x, y)
    if (-x * x + y * y - 1 - D * x * x * y * y) % P != 0:
        raise ValueError("point not on curve")
    return p


def _encodepoint(p) -> bytes:
    x, y = p
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    try:
        a = _decodepoint(pub)
        r = _decodepoint(sig[:32])
    except ValueError:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= 2**253:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little")
    lhs = _scalarmult(B, s)
    rhs = _edwards(r, _scalarmult(a, h))
    return _encodepoint(lhs) == _encodepoint(rhs)


class _CBOR:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def _take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("truncated CBOR")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def _head(self):
        b = self._take(1)[0]
        major, ai = b >> 5, b & 0x1F
        if ai < 24:
            return major, ai, ai
        if ai == 24:
            return major, ai, self._take(1)[0]
        if ai == 25:
            return major, ai, int.from_bytes(self._take(2), "big")
        if ai == 26:
            return major, ai, int.from_bytes(self._take(4), "big")
        if ai == 27:
            return major, ai, int.from_bytes(self._take(8), "big")
        raise ValueError("indefinite CBOR unsupported")

    def decode(self):
        major, _ai, val = self._head()
        if major == 0:
            return val
        if major == 1:
            return -1 - val
        if major == 2:
            return self._take(val)
        if major == 3:
            return self._take(val).decode("utf-8")
        if major == 4:
            return [self.decode() for _ in range(val)]
        if major == 5:
            out = {}
            for _ in range(val):
                k = self.decode()
                out[k] = self.decode()
            return out
        if major == 6:
            return ("tag", val, self.decode())
        if major == 7:
            if val == 22:
                return None
            if val == 20:
                return False
            if val == 21:
                return True
            raise ValueError("unsupported simple")
        raise ValueError("unsupported CBOR major")

    def finish(self):
        if self.pos != len(self.data):
            raise ValueError("trailing CBOR bytes")


def _cbor_head(major: int, val: int) -> bytes:
    if val < 24:
        return bytes([(major << 5) | val])
    if val < 256:
        return bytes([(major << 5) | 24, val])
    if val < 65536:
        return bytes([(major << 5) | 25]) + val.to_bytes(2, "big")
    if val < 2**32:
        return bytes([(major << 5) | 26]) + val.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + val.to_bytes(8, "big")


def _cbor_bstr(b: bytes) -> bytes:
    return _cbor_head(2, len(b)) + b


def _sig_structure(protected: bytes, payload: bytes) -> bytes:
    return (
        _cbor_head(4, 4)
        + _cbor_head(3, 10) + b"Signature1"
        + _cbor_bstr(protected)
        + _cbor_bstr(b"")
        + _cbor_bstr(payload)
    )


def _hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _inclusion_root(entry_cbor: bytes, tree_size: int, leaf_index: int, path) -> bytes:
    if tree_size == 0 or leaf_index >= tree_size:
        raise ValueError("inclusion index")
    r = hashlib.sha256(b"\x00" + entry_cbor).digest()
    fn, sn = leaf_index, tree_size - 1
    for p in path:
        if sn == 0:
            raise ValueError("extra path")
        if fn & 1 == 1 or fn == sn:
            r = _hash_node(p, r)
            if fn & 1 == 0:
                while fn & 1 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _hash_node(r, p)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ValueError("incomplete path")
    return r


def verify_inclusion_receipt(receipt: bytes, entry: bytes, pub: bytes) -> bytes:
    dec = _CBOR(receipt)
    top = dec.decode()
    dec.finish()
    if isinstance(top, tuple) and top[0] == "tag" and top[1] == 399:
        parts = top[2]
        if not isinstance(parts, list) or len(parts) != 2:
            raise ValueError("hybrid wrapper")
        ed_raw = parts[0]
    else:
        ed_raw = receipt
    d2 = _CBOR(ed_raw)
    cose = d2.decode()
    d2.finish()
    if not (isinstance(cose, tuple) and cose[0] == "tag" and cose[1] == 18):
        raise ValueError("COSE_Sign1 tag")
    arr = cose[2]
    if not isinstance(arr, list) or len(arr) != 4:
        raise ValueError("COSE_Sign1 array")
    protected, unprotected, detached, signature = arr
    if detached is not None:
        raise ValueError("detached payload expected")
    pd = _CBOR(protected)
    pmap = pd.decode()
    pd.finish()
    if not isinstance(pmap, dict) or pmap.get(1) not in (-19, -8):
        raise ValueError("protected alg")
    if not isinstance(unprotected, dict) or 396 not in unprotected:
        raise ValueError("unprotected proof")
    vdp = unprotected[396]
    if not isinstance(vdp, dict) or -1 not in vdp:
        raise ValueError("inclusion proof map")
    content = vdp[-1][0]
    cd = _CBOR(content)
    proof = cd.decode()
    cd.finish()
    if not isinstance(proof, list) or len(proof) != 3:
        raise ValueError("inclusion proof array")
    tree_size, leaf_index, path = proof
    root = _inclusion_root(entry, tree_size, leaf_index, path)
    if not ed25519_verify(pub, _sig_structure(protected, root), signature):
        raise ValueError("ed25519 signature invalid")
    return root


def main(argv) -> int:
    if len(argv) != 4:
        print("usage: verify_receipt.py RECEIPT ENTRY PUB_HEX", file=sys.stderr)
        return 2
    receipt = open(argv[1], "rb").read()
    entry = open(argv[2], "rb").read()
    pub = bytes.fromhex(argv[3].strip())
    try:
        root = verify_inclusion_receipt(receipt, entry, pub)
    except Exception as exc:  # fail closed
        print(f"VERIFY_FAILED: {exc}", file=sys.stderr)
        return 2
    print(root.hex())
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
