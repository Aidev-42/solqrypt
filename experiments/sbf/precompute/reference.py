"""Independent host reference for the M5.4.1 precomputed values (Python standard library only).

Implements, directly from FIPS 204 and without mldsa-native:
  * tr = H(pk, 64) = SHAKE256(pk) truncated to 64 bytes;
  * ExpandA (Algorithm 32) with RejNTTPoly (Algorithm 30) and CoeffFromThreeBytes
    (Algorithm 14): A[r][s] = RejNTTPoly(rho || s || r), coefficients in [0, q);
  * pkDecode of t1 (Algorithm 23, SimpleBitUnpack with 10 bits) and NTT (Algorithm 41,
    zeta = 1753, bit-reversed powers) of t1 * 2^d.

`check_region(pk, region)` parses a 36,928-byte derived region written by the program
(tr, then 6 t1 hat rows, then 30 A hat entries, int32 little-endian) and compares:
A hat exactly, tr exactly, and t1 hat modulo q (the library's NTT output is a signed
representative with |c| < 9 * floor((5q + 3) / 4), congruent to the FIPS 204 value).
It also checks every stored coefficient lies in the range the program enforces.
"""
import hashlib
import struct

Q = 8380417
N = 256
K, L = 6, 5
D = 13
ZETA = 1753
NTT_BOUND = 9 * ((5 * Q + 3) // 4)
KEY_BYTES, TR_BYTES, POLY_BYTES = 1952, 64, 1024
REGION_BYTES = TR_BYTES + K * POLY_BYTES + K * L * POLY_BYTES


def bitrev8(value: int) -> int:
    return int(f"{value:08b}"[::-1], 2)


ZETAS = [pow(ZETA, bitrev8(k), Q) for k in range(N)]


def rej_ntt_poly(seed: bytes) -> list:
    """FIPS 204 Algorithm 30 over the SHAKE128 stream of `seed` (34 bytes)."""
    length = 168 * 8
    while True:
        stream = hashlib.shake_128(seed).digest(length)
        coefficients, position = [], 0
        while len(coefficients) < N and position + 3 <= len(stream):
            b0, b1, b2 = stream[position], stream[position + 1], stream[position + 2]
            position += 3
            value = b0 | (b1 << 8) | ((b2 & 0x7F) << 16)  # Algorithm 14
            if value < Q:
                coefficients.append(value)
        if len(coefficients) == N:
            return coefficients
        length *= 2  # SHAKE output is prefix-consistent; extend and resample.


def expand_a(rho: bytes) -> list:
    """A[r][s] = RejNTTPoly(rho || IntegerToBytes(s, 1) || IntegerToBytes(r, 1))."""
    return [[rej_ntt_poly(rho + bytes([s, r])) for s in range(L)] for r in range(K)]


def t1_unpack(pk: bytes) -> list:
    rows = []
    for r in range(K):
        packed = pk[32 + r * 320:32 + (r + 1) * 320]
        value = int.from_bytes(packed, "little")
        rows.append([(value >> (10 * i)) & 0x3FF for i in range(N)])
    return rows


def ntt(w: list) -> list:
    """FIPS 204 Algorithm 41."""
    w = [x % Q for x in w]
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


def expected(pk: bytes):
    assert len(pk) == KEY_BYTES
    tr = hashlib.shake_256(pk).digest(TR_BYTES)
    t1hat = [ntt([c << D for c in row]) for row in t1_unpack(pk)]
    ahat = expand_a(pk[:32])
    return tr, t1hat, ahat


def unpack_poly(data: bytes) -> list:
    return list(struct.unpack("<256i", data))


def check_region(pk: bytes, region: bytes) -> dict:
    """Compare a stored region with the independent computation. Returns a report."""
    assert len(region) == REGION_BYTES
    tr, t1hat, ahat = expected(pk)
    report = {"tr": region[:TR_BYTES] == tr, "t1hatModQ": True, "ahatExact": True, "ranges": True}
    offset = TR_BYTES
    for r in range(K):
        stored = unpack_poly(region[offset:offset + POLY_BYTES])
        offset += POLY_BYTES
        report["t1hatModQ"] &= [c % Q for c in stored] == t1hat[r]
        report["ranges"] &= all(-NTT_BOUND < c < NTT_BOUND for c in stored)
    for r in range(K):
        for s in range(L):
            stored = unpack_poly(region[offset:offset + POLY_BYTES])
            offset += POLY_BYTES
            report["ahatExact"] &= stored == ahat[r][s]
            report["ranges"] &= all(0 <= c < Q for c in stored)
    report["all"] = all(report.values())
    return report
