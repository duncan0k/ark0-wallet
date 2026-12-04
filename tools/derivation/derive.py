"""The wallet's key derivation (src-tauri/src/keys.rs), computed independently with Python's standard
library only: PBKDF2 for the BIP-39 seed, HMAC for HKDF-SHA-512 (RFC 5869). It prints the test vectors
that src-tauri/tests/vectors/derivation.json holds and keys.rs is tested against.

    python tools/derivation/derive.py > src-tauri/tests/vectors/derivation.json

A 24-word wallet's 64-byte BIP-39 seed (no passphrase) is HKDF's input key material, the salt is fixed, and
the info names the wallet, the derivation's version, the network (SHA-256 of the signet challenge), the
algorithm, the template, the account, the chain, the index and an attempt counter, each field with a
two-byte big-endian length in front. Every template has keys of its own. A BIP-340 key takes the first
attempt from 0 whose output is a valid secret key; an ML-DSA-44 key is FIPS 204 KeyGen on the output of
attempt 0.

The pq2 template ("e2-pq2") has two keys per output, both at account 0 and attempt 0, at a fresh index on
the receiving chain (0) or the change chain (1): an ML-DSA-44 key (32 bytes of output, KeyGen_internal) and
an SLH-DSA-SHA2-128s key (48 bytes of output: SK.seed, SK.prf, PK.seed; FIPS 205 slh_keygen_internal).
Their public keys and the pq2 address are computed here too, by a plain implementation of the two key
generations (FIPS 204 Algorithm 6, FIPS 205 Algorithm 18) and of the P2MR tree, so that the vectors do not
come from the code they test.

With --version 2, print derivation-v2.json: HKDF-SHA512 with the v2 salt splits the BIP-39
seed into ec_root and pq_root, using length-prefixed wallet/version/network/root infos.
HMAC-SHA256 labels name algorithm, template, decimal chain/index; Schnorr uses a separate
output witness s and rejection sampling under the fixed rescue statement key. ML-DSA uses
xi and SLH-DSA the first 48 bytes of two HMAC blocks. Plain secp256k1 multiplication gives
x-only keys. This implementation reads no code or vectors. Version 1 remains the default,
opens existing addresses, and the app does not use version 2 yet.
"""
import argparse
import hashlib
import hmac
import json
import struct

CHALLENGE = "5121026fc5d8e79a9fbc8bc3dea07d82641d16717ce0b000c13c512d8e8c1788c6e5da51ae"
SALT = b"ark0-wallet key derivation v1"
CURVE_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
# Each template and the algorithms of its leaves.
TEMPLATES = [("c0-schnorr", ["schnorr"]), ("c0-mldsa44", ["mldsa44"]), ("e0-hybrid", ["schnorr", "mldsa44"])]
# The pq2 rows: these indices on both chains.
PQ2_INDICES = [0, 1, 19]
# 24-word phrases of the BIP-39 reference vectors (entropy repeated over 32 bytes).
WALLETS = [
    ("00", " ".join(["abandon"] * 23 + ["art"])),
    ("7f", " ".join(["legal", "winner", "thank", "year", "wave", "sausage", "worth", "useful"] * 2
                    + ["legal", "winner", "thank", "year", "wave", "sausage", "worth", "title"])),
    ("80", " ".join(["letter", "advice", "cage", "absurd", "amount", "doctor", "acoustic", "avoid"] * 2
                    + ["letter", "advice", "cage", "absurd", "amount", "doctor", "acoustic", "bless"])),
    ("ff", " ".join(["zoo"] * 23 + ["vote"])),
]


def info(fields):
    return b"".join(struct.pack(">H", len(f)) + f for f in fields)


def hkdf_sha512(ikm, salt, info_bytes, length):
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info_bytes + bytes([counter]), hashlib.sha512).digest()
        okm += block
        counter += 1
    return okm[:length]


def key(seed, network, algorithm, template, attempt, chain=0, index=0, length=32):
    label = info([b"ark0-wallet", b"v1", network, algorithm.encode(), template.encode(),
                  struct.pack(">I", 0), struct.pack(">I", chain), struct.pack(">I", index), bytes([attempt])])
    return label, hkdf_sha512(seed, SALT, label, length)


# ---- ML-DSA-44 key generation (FIPS 204 Algorithm 6, KeyGen_internal) ----

Q = 8380417
N = 256
ZETA = 1753


def _bitrev8(i):
    return int(f"{i:08b}"[::-1], 2)


ZETAS = [pow(ZETA, _bitrev8(i), Q) for i in range(N)]


def ntt(w):
    w = list(w)
    m, length = 0, 128
    while length >= 1:
        start = 0
        while start < N:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * length
        length //= 2
    return w


def ntt_inverse(w):
    w = list(w)
    m, length = 256, 1
    while length < N:
        start = 0
        while start < N:
            m -= 1
            z = Q - ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = z * (t - w[j + length]) % Q
            start += 2 * length
        length *= 2
    f = 8347681  # 256^-1 mod q
    return [x * f % Q for x in w]


def rej_ntt_poly(seed):
    stream = hashlib.shake_128(seed).digest(894 * 3)
    out, pos = [], 0
    while len(out) < N:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(len(stream) * 2)
        z = stream[pos] | stream[pos + 1] << 8 | (stream[pos + 2] & 0x7F) << 16
        pos += 3
        if z < Q:
            out.append(z)
    return out


def rej_bounded_poly(seed):
    stream = hashlib.shake_256(seed).digest(1024)
    out, pos = [], 0
    while len(out) < N:
        if pos >= len(stream):
            stream = hashlib.shake_256(seed).digest(len(stream) * 2)
        b = stream[pos]
        pos += 1
        for z in (b & 15, b >> 4):
            if z < 15 and len(out) < N:
                out.append((2 - z % 5) % Q)  # eta = 2
    return out


def mldsa44_public_key(xi):
    k, l = 4, 4
    h = hashlib.shake_256(xi + bytes([k, l])).digest(128)
    rho, rho2 = h[:32], h[32:96]
    a = [[rej_ntt_poly(rho + bytes([s, r])) for s in range(l)] for r in range(k)]
    s1 = [rej_bounded_poly(rho2 + struct.pack("<H", r)) for r in range(l)]
    s2 = [rej_bounded_poly(rho2 + struct.pack("<H", r + l)) for r in range(k)]
    s1_hat = [ntt(p) for p in s1]
    pk = bytearray(rho)
    for r in range(k):
        acc = [0] * N
        for s in range(l):
            acc = [(x + y * z) % Q for x, y, z in zip(acc, a[r][s], s1_hat[s])]
        t = [(x + y) % Q for x, y in zip(ntt_inverse(acc), s2[r])]
        t1 = [(x - ((x % 8192) - 8192 if x % 8192 > 4096 else x % 8192)) >> 13 for x in t]  # Power2Round, d = 13
        bits = sum(c << (10 * i) for i, c in enumerate(t1))
        pk += bits.to_bytes(320, "little")
    return bytes(pk)


# ---- SLH-DSA-SHA2-128s key generation (FIPS 205 Algorithm 18, slh_keygen_internal) ----

SLH_N, SLH_HP, SLH_D, SLH_LEN, SLH_W = 16, 9, 7, 35, 16
WOTS_HASH, WOTS_PK, TREE, WOTS_PRF = 0, 1, 2, 5


def _adrs_c(layer, tree, kind, keypair=0, chain_or_height=0, hash_or_index=0):
    """The 22-byte compressed address of the SHA-2 instances."""
    return bytes([layer]) + tree.to_bytes(8, "big") + bytes([kind]) + struct.pack(">III", keypair, chain_or_height, hash_or_index)


def _sha2_n(pk_seed, adrs, data):
    return hashlib.sha256(pk_seed + bytes(64 - SLH_N) + adrs + data).digest()[:SLH_N]


def slh_public_root(sk_seed, pk_seed):
    layer = SLH_D - 1

    def wots_pk(i):
        tops = b""
        for c in range(SLH_LEN):
            x = _sha2_n(pk_seed, _adrs_c(layer, 0, WOTS_PRF, i, c, 0), sk_seed)
            for j in range(SLH_W - 1):
                x = _sha2_n(pk_seed, _adrs_c(layer, 0, WOTS_HASH, i, c, j), x)
            tops += x
        return _sha2_n(pk_seed, _adrs_c(layer, 0, WOTS_PK, i), tops)

    nodes = [wots_pk(i) for i in range(1 << SLH_HP)]
    for z in range(1, SLH_HP + 1):
        nodes = [_sha2_n(pk_seed, _adrs_c(layer, 0, TREE, 0, z, i), nodes[2 * i] + nodes[2 * i + 1]) for i in range(len(nodes) // 2)]
    return nodes[0]


def slhdsa128s_public_key(seed48):
    sk_seed, pk_seed = seed48[:16], seed48[32:48]
    return pk_seed + slh_public_root(sk_seed, pk_seed)


# ---- the pq2 output: two leaves of version 0xe2 at depth one ----

def tagged(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def compact_size(n):
    return bytes([n]) if n < 0xFD else b"\xfd" + struct.pack("<H", n)


def tap_leaf(script, version=0xE2):
    return tagged("TapLeaf", bytes([version]) + compact_size(len(script)) + script)


def pq_leaf_scripts(mldsa44_pk, slh_pk):
    s1 = (b"\x4d\x08\x02" + mldsa44_pk[:520] + b"\x4d\x08\x02" + mldsa44_pk[520:1040] + b"\x4d\x10\x01"
          + mldsa44_pk[1040:] + b"\xf0")
    slh1 = b"\x20" + slh_pk + b"\xf1"
    return s1, slh1


def tap_branch(left, right):
    a, b = sorted((left, right))
    return tagged("TapBranch", a + b)


def pq2_root(mldsa44_pk, slh_pk):
    s1, slh1 = pq_leaf_scripts(mldsa44_pk, slh_pk)
    return tap_branch(tap_leaf(s1), tap_leaf(slh1))


BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def p2mr_address(root, hrp="tb"):
    """bech32m (BIP-350) of witness version 2."""
    acc, bits, data = 0, 0, [2]
    for byte in root:
        acc = acc << 8 | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append(acc >> bits & 31)
    if bits:
        data.append(acc << (5 - bits) & 31)
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    pm = _polymod(expanded + data + [0] * 6) ^ 0x2BC830A3
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in data + checksum)


def pq2_row(seed, network, chain, index):
    ml_info, ml_seed = key(seed, network, "mldsa44", "e2-pq2", 0, chain, index, 32)
    slh_info, slh_seed = key(seed, network, "slhdsa128s", "e2-pq2", 0, chain, index, 48)
    assert (len(ml_info), len(slh_info)) == (89, 92)
    ml_pk = mldsa44_public_key(ml_seed)
    slh_pk = slhdsa128s_public_key(slh_seed)
    return {
        "template": "e2-pq2", "account": 0, "chain": chain, "index": index, "attempt": 0,
        "mldsa44": {"info": ml_info.hex(), "keygen_seed": ml_seed.hex(),
                    "public_key_sha256": hashlib.sha256(ml_pk).hexdigest()},
        "slhdsa128s": {"info": slh_info.hex(), "keygen_seed": slh_seed.hex(), "public_key": slh_pk.hex(),
                       "public_key_sha256": hashlib.sha256(slh_pk).hexdigest()},
        "address": p2mr_address(pq2_root(ml_pk, slh_pk)),
    }


def main():
    network = hashlib.sha256(bytes.fromhex(CHALLENGE)).digest()
    wallets = []
    for byte, phrase in WALLETS:
        seed = hashlib.pbkdf2_hmac("sha512", phrase.encode(), b"mnemonic", 2048, 64)
        keys = []
        for template, algorithms in TEMPLATES:
            for algorithm in algorithms:
                attempt = 0
                label, out = key(seed, network, algorithm, template, attempt)
                while algorithm == "schnorr" and not 0 < int.from_bytes(out, "big") < CURVE_ORDER:
                    attempt += 1
                    label, out = key(seed, network, algorithm, template, attempt)
                keys.append({"template": template, "algorithm": algorithm, "account": 0, "chain": 0, "index": 0,
                             "attempt": attempt, "info": label.hex(),
                             ("secret_key" if algorithm == "schnorr" else "keygen_seed"): out.hex()})
        pq2 = [pq2_row(seed, network, chain, index) for chain in (0, 1) for index in PQ2_INDICES]
        wallets.append({"entropy": byte * 32, "phrase": phrase, "bip39_seed": seed.hex(), "keys": keys, "pq2": pq2})
    print(json.dumps({
        "generator": "tools/derivation/derive.py",
        "salt": SALT.decode(),
        "signet_challenge": CHALLENGE,
        "network_id": network.hex(),
        "wallets": wallets,
    }, indent=1))


# ---- Version 2: independent roots and per-output keys ----

V2_SALT = b"ark0-wallet key derivation v2"
V2_LABELS = {
    "ec_root": "ark0-wallet v2 ec root",
    "pq_root": "ark0-wallet v2 pq root",
    "key": "ark0-wallet v2 <algorithm> <template> <chain>/<index>",
    "schnorr_key": "ark0-wallet v2 schnorr key",
}
V2_TEMPLATES = [("c0-pq2", ["mldsa44", "slhdsa128s"]),
                ("e2-pq2", ["mldsa44", "slhdsa128s"]),
                ("e4-hybrid3", ["schnorr", "mldsa44", "slhdsa128s"])]
V2_POSITIONS = [(0, 0), (0, 1), (1, 0), (1, 2147483647)]
FIELD = 2**256 - 2**32 - 977
GENERATOR = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
             0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % FIELD == 0:
        return None
    if a == b:
        slope = 3 * a[0]**2 * pow(2 * a[1], FIELD - 2, FIELD) % FIELD
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], FIELD - 2, FIELD) % FIELD
    x = (slope**2 - a[0] - b[0]) % FIELD
    return x, (slope * (a[0] - x) - a[1]) % FIELD


def xonly(secret):
    scalar = int.from_bytes(secret, "big")
    result, point = None, GENERATOR
    while scalar:
        if scalar & 1:
            result = point_add(result, point)
        point = point_add(point, point)
        scalar >>= 1
    return result[0].to_bytes(32, "big")


def v2_mac(key, message):
    return hmac.new(key, message, hashlib.sha256).digest()


def v2_tree(template, ml_pk, slh_pk, ec_pk):
    version = {"c0-pq2": 0xC0, "e2-pq2": 0xE2, "e4-hybrid3": 0xE4}[template]
    s1, slh1 = pq_leaf_scripts(ml_pk, slh_pk)
    b, c = tap_leaf(s1, version), tap_leaf(slh1, version)
    pq_branch = tap_branch(b, c)
    if template == "e4-hybrid3":
        schnorr = b"\x20" + ec_pk + b"\xac"
        a = tap_leaf(schnorr, version)
        root = tap_branch(a, pq_branch)
        paths = [("schnorr", schnorr, a, pq_branch), ("mldsa44", s1, b, c + a), ("slhdsa128s", slh1, c, b + a)]
    else:
        root = pq_branch
        paths = [("mldsa44", s1, b, c), ("slhdsa128s", slh1, c, b)]

    leaves = []
    for role, script, leaf_hash, siblings in paths:
        leaf = {"role": role, "leaf_version": f"{version:02x}"}
        if role == "mldsa44":
            leaf["script_sha256"] = hashlib.sha256(script).hexdigest()
        else:
            leaf["script"] = script.hex()
        leaf.update(leaf_hash=leaf_hash.hex(), control_block=(bytes([version | 1]) + siblings).hex())
        leaves.append(leaf)
    return {"leaves": leaves, "merkle_root": root.hex(), "script_pubkey": (b"\x52\x20" + root).hex(),
            "address": p2mr_address(root)}


def v2_outputs(ec_root, pq_root):
    outputs = []
    for template, algorithms in V2_TEMPLATES:
        for chain, index in V2_POSITIONS:
            row = {"template": template, "chain": chain, "index": index}
            ec_pk = None
            for algorithm in algorithms:
                label = f"ark0-wallet v2 {algorithm} {template} {chain}/{index}"
                root = ec_root if algorithm == "schnorr" else pq_root
                first = v2_mac(label.encode("ascii"), root + b"\x00")
                key_row = {"label": label}
                if algorithm == "schnorr":
                    for attempt in range(256):
                        secret = v2_mac(V2_LABELS["schnorr_key"].encode("ascii"), first + bytes([attempt]))
                        if 0 < int.from_bytes(secret, "big") < CURVE_ORDER:
                            break
                    else:
                        raise ValueError("no Schnorr key after 256 attempts")
                    ec_pk = xonly(secret)
                    key_row.update(s=first.hex(), attempt=attempt, secret_key=secret.hex(), xonly=ec_pk.hex())
                elif algorithm == "mldsa44":
                    ml_pk = mldsa44_public_key(first)
                    key_row.update(xi=first.hex(), public_key_sha256=hashlib.sha256(ml_pk).hexdigest())
                else:
                    seed48 = (first + v2_mac(label.encode("ascii"), root + b"\x01"))[:48]
                    slh_pk = slhdsa128s_public_key(seed48)
                    key_row.update(seed48=seed48.hex(), public_key=slh_pk.hex())
                row[algorithm] = key_row
            row.update(v2_tree(template, ml_pk, slh_pk, ec_pk))
            outputs.append(row)
    return outputs


def main_v2():
    network = hashlib.sha256(bytes.fromhex(CHALLENGE)).digest()
    ec_info = info([b"ark0-wallet", b"v2", network, b"ec root"])
    pq_info = info([b"ark0-wallet", b"v2", network, b"pq root"])
    wallets = []
    for byte, phrase in WALLETS:
        seed = hashlib.pbkdf2_hmac("sha512", phrase.encode("ascii"), b"mnemonic", 2048, 64)
        prk = hmac.new(V2_SALT, seed, hashlib.sha512).digest()
        ec_root = hkdf_sha512(seed, V2_SALT, ec_info, 32)
        pq_root = hkdf_sha512(seed, V2_SALT, pq_info, 32)
        wallets.append({"entropy": byte * 32, "phrase": phrase, "bip39_seed": seed.hex(), "prk": prk.hex(),
                        "ec_root_info": ec_info.hex(), "pq_root_info": pq_info.hex(),
                        "ec_root": ec_root.hex(), "pq_root": pq_root.hex(), "outputs": v2_outputs(ec_root, pq_root)})
    ec_root, pq_root = bytes(range(32)), bytes(range(32, 64))
    print(json.dumps({"generator": "tools/derivation/derive.py", "derivation": 2, "salt": V2_SALT.decode("ascii"),
                      "signet_challenge": CHALLENGE, "network_id": network.hex(), "labels": V2_LABELS,
                      "wallets": wallets, "common": {"ec_root": ec_root.hex(), "pq_root": pq_root.hex(),
                                                     "outputs": v2_outputs(ec_root, pq_root)}}, indent=1))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", type=int, choices=(1, 2), default=1)
    args = parser.parse_args()
    if args.version == 2:
        main_v2()
    else:
        main()
