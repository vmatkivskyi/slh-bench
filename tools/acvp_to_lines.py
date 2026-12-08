"""Converts ACVP internalProjection.json (SLH-DSA keyGen/sigGen/sigVer) into the line format of
build/slh_tool kat. ACVP files are untrusted data: json.load only, nothing is executed.
Usage: python3 -I tools/acvp_to_lines.py <tag> <internalProjection.json> [expectedResults.json] > out.lines

Lines:
  F <tag>
  K <set> <tcId> <skSeed> <skPrf> <pkSeed> <sk> <pk>
  V <set> <tcId> <mode> <ctx|-> <msg|-> <pk> <sig|-> <expect 0|1>
  G <set> <tcId> <mode> <addrnd|-> <ctx|-> <msg|-> <sk> <sig>
mode: I — internal (M as is); E — external pure (the C code builds M'); P — external preHash (HashSLH-DSA):
this script builds M' = 0x01 || |ctx| || ctx || OID || PH(M), and the C code calls the internal function.
Sets other than SHA2-128s/128f/128-24 are skipped (counted on stderr).
"""
import hashlib
import json
import struct
import sys

SETS = {"SLH-DSA-SHA2-128s": "128s", "SLH-DSA-SHA2-128f": "128f", "SLH-DSA-SHA2-128-24": "128-24"}

# ---- SHA-512/t in pure Python (LibreSSL in the system python3 lacks sha512_224/sha512_256)
_K512 = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538,
    0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe,
    0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235,
    0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5, 0x983e5152ee66dfab,
    0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
    0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df, 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218,
    0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8, 0x19a4c116b8d2d0c8, 0x1e376c085141ab53,
    0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c,
    0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6,
    0x113f9804bef90dae, 0x1b710b35131c471b, 0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817]
_M = (1 << 64) - 1
IV512 = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
         0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]
IV512_224 = [0x8C3D37C819544DA2, 0x73E1996689DCD4D6, 0x1DFAB7AE32FF9C82, 0x679DD514582F9FCF,
             0x0F6D2B697BD44DA8, 0x77E36F7304C48942, 0x3F9D85A86A1D36C8, 0x1112E6AD91D692A1]
IV512_256 = [0x22312194FC2BF72C, 0x9F555FA3C84C64C2, 0x2393B86B6F53B151, 0x963877195940EABD,
             0x96283EE2A88EFFE3, 0xBE5E1E2553863992, 0x2B0199FC2C85B8AA, 0x0EB72DDC81C52CA2]


def _ror(x, n):
    return ((x >> n) | (x << (64 - n))) & _M


def sha512_iv(data, iv, outlen):
    h = list(iv)
    ml = len(data) * 8
    data = data + b"\x80" + b"\x00" * ((112 - (len(data) + 1) % 128) % 128) + ml.to_bytes(16, "big")
    for off in range(0, len(data), 128):
        w = list(struct.unpack(">16Q", data[off:off + 128]))
        for i in range(16, 80):
            s0 = _ror(w[i - 15], 1) ^ _ror(w[i - 15], 8) ^ (w[i - 15] >> 7)
            s1 = _ror(w[i - 2], 19) ^ _ror(w[i - 2], 61) ^ (w[i - 2] >> 6)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & _M)
        a, b, c, d, e, f, g, hh = h
        for i in range(80):
            t1 = (hh + (_ror(e, 14) ^ _ror(e, 18) ^ _ror(e, 41)) + ((e & f) ^ (~e & g)) + _K512[i] + w[i]) & _M
            t2 = ((_ror(a, 28) ^ _ror(a, 34) ^ _ror(a, 39)) + ((a & b) ^ (a & c) ^ (b & c))) & _M
            hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & _M, c, b, a, (t1 + t2) & _M
        h = [(x + y) & _M for x, y in zip(h, [a, b, c, d, e, f, g, hh])]
    return b"".join(x.to_bytes(8, "big") for x in h)[:outlen]


def _selfcheck():
    assert sha512_iv(b"abc", IV512, 64) == hashlib.sha512(b"abc").digest()
    assert sha512_iv(b"x" * 300, IV512, 64) == hashlib.sha512(b"x" * 300).digest()
    assert sha512_iv(b"abc", IV512_224, 28).hex() == "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa"
    assert sha512_iv(b"abc", IV512_256, 32).hex() == "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"


# hashAlg -> (last OID byte under 2.16.840.1.101.3.4.2.x, function)
PH = {
    "SHA2-256": (0x01, lambda m: hashlib.sha256(m).digest()),
    "SHA2-384": (0x02, lambda m: hashlib.sha384(m).digest()),
    "SHA2-512": (0x03, lambda m: hashlib.sha512(m).digest()),
    "SHA2-224": (0x04, lambda m: hashlib.sha224(m).digest()),
    "SHA2-512/224": (0x05, lambda m: sha512_iv(m, IV512_224, 28)),
    "SHA2-512/256": (0x06, lambda m: sha512_iv(m, IV512_256, 32)),
    "SHA3-224": (0x07, lambda m: hashlib.sha3_224(m).digest()),
    "SHA3-256": (0x08, lambda m: hashlib.sha3_256(m).digest()),
    "SHA3-384": (0x09, lambda m: hashlib.sha3_384(m).digest()),
    "SHA3-512": (0x0A, lambda m: hashlib.sha3_512(m).digest()),
    "SHAKE-128": (0x0B, lambda m: hashlib.shake_128(m).digest(32)),
    "SHAKE-256": (0x0C, lambda m: hashlib.shake_256(m).digest(64)),
}


def prehash_mprime(ctx, msg, alg):
    last, fn = PH[alg]
    oid = bytes([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last])
    return bytes([1, len(ctx)]) + ctx + oid + fn(msg)


def hx(s):
    return s if s else "-"


def main():
    _selfcheck()
    tag, path = sys.argv[1], sys.argv[2]
    exp_path = sys.argv[3] if len(sys.argv) > 3 else None
    d = json.load(open(path))
    expected = {}
    if exp_path:
        for g in json.load(open(exp_path))["testGroups"]:
            for t in g["tests"]:
                expected[t["tcId"]] = t
    mode = d["mode"]
    out = sys.stdout
    out.write("F %s\n" % tag)
    skipped = 0
    mismatch = 0
    for g in d["testGroups"]:
        ps = g["parameterSet"]
        if ps not in SETS:
            skipped += len(g["tests"])
            continue
        s = SETS[ps]
        iface = g.get("signatureInterface")
        pre = g.get("preHash")
        for t in g["tests"]:
            tc = t["tcId"]
            if mode == "keyGen":
                if exp_path and (expected[tc]["sk"] != t["sk"] or expected[tc]["pk"] != t["pk"]):
                    mismatch += 1
                out.write("K %s %d %s %s %s %s %s\n" % (s, tc, t["skSeed"], t["skPrf"], t["pkSeed"], t["sk"], t["pk"]))
                continue
            msg = t.get("message", "")
            ctx = t.get("context", "") if iface == "external" else ""
            if iface == "internal":
                m = "I"
            elif pre == "pure":
                m = "E"
            elif pre == "preHash":
                m = "P"
                msg = prehash_mprime(bytes.fromhex(ctx), bytes.fromhex(msg), t["hashAlg"]).hex()
                ctx = ""
            else:
                raise SystemExit("unknown interface %r/%r" % (iface, pre))
            if mode == "sigVer":
                tp = t["testPassed"]
                if exp_path and expected[tc]["testPassed"] != tp:
                    mismatch += 1
                out.write("V %s %d %s %s %s %s %s %d\n" % (s, tc, m, hx(ctx), hx(msg), t["pk"], hx(t["signature"]), 1 if tp else 0))
            elif mode == "sigGen":
                ar = "" if g["deterministic"] else t["additionalRandomness"]
                if exp_path and expected[tc]["signature"] != t["signature"]:
                    mismatch += 1
                out.write("G %s %d %s %s %s %s %s %s\n" % (s, tc, m, hx(ar), hx(ctx), hx(msg), t["sk"], t["signature"]))
    sys.stderr.write("%s: mode=%s skipped(other sets)=%d expected-vs-projection mismatches=%d\n" % (tag, mode, skipped, mismatch))


main()
