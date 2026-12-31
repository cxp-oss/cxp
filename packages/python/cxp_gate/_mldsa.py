"""Pure-Python NIST FIPS 204 ML-DSA-65 / ML-DSA-87 implementation.

Ported 1:1 from ``@cxp-js/sign`` (``ml-dsa-65.ts`` and ``ml-dsa-87.ts``) using
only the Python standard library (``hashlib.shake_128`` / ``shake_256``,
``secrets.token_bytes`` and ``hmac.compare_digest``). This is the fallback when
OpenSSL >= 3.5 native ML-DSA or optional ``cryptography`` is unavailable.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

Q = 8380417
Q_HALF = (Q - 1) >> 1
N = 256
GAMMA1 = 524288
GAMMA2 = 261888
TWO_GAMMA2 = 523776
INV_256 = 8347681
ZETA_ROOT = 1753


@dataclass(frozen=True)
class Params:
    name: str
    k: int
    l: int
    eta: int
    tau: int
    c_tilde_bytes: int
    omega: int
    beta: int
    pk_bytes: int
    sk_bytes: int
    sig_bytes: int


ML_DSA_65 = Params("ML-DSA-65", 6, 5, 4, 49, 48, 55, 196, 1952, 4032, 3309)
ML_DSA_87 = Params("ML-DSA-87", 8, 7, 2, 60, 64, 75, 120, 2592, 4896, 4627)


def mod_q(a: int) -> int:
    r = a % Q
    return r + Q if r < 0 else r


def add_mod(a: int, b: int) -> int:
    s = a + b
    return s - Q if s >= Q else s


def sub_mod(a: int, b: int) -> int:
    d = a - b
    return d + Q if d < 0 else d


def mul_mod(a: int, b: int) -> int:
    return (a * b) % Q


def center_mod(a: int) -> int:
    r = mod_q(a)
    return r - Q if r > Q_HALF else r


def pow_mod(base: int, exp: int) -> int:
    result = 1
    b = mod_q(base)
    e = exp
    while e > 0:
        if e & 1:
            result = mul_mod(result, b)
        b = mul_mod(b, b)
        e >>= 1
    return result


def bit_rev_8(v: int) -> int:
    r = 0
    for i in range(8):
        r = (r << 1) | ((v >> i) & 1)
    return r


ZETAS = [pow_mod(ZETA_ROOT, bit_rev_8(i)) for i in range(256)]


def ntt(poly: list[int]) -> list[int]:
    w = [mod_q(x) for x in poly]
    m = 0
    length = 128
    while length >= 1:
        start = 0
        step = length * 2
        while start < N:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = (z * w[j + length]) % Q
                w[j + length] = sub_mod(w[j], t)
                w[j] = add_mod(w[j], t)
            start += step
        length >>= 1
    return w


def inv_ntt(poly: list[int]) -> list[int]:
    w = [mod_q(x) for x in poly]
    m = 256
    length = 1
    while length < N:
        start = 0
        step = length * 2
        while start < N:
            m -= 1
            z = sub_mod(0, ZETAS[m])
            for j in range(start, start + length):
                t = w[j]
                w[j] = add_mod(t, w[j + length])
                w[j + length] = (z * sub_mod(t, w[j + length])) % Q
            start += step
        length <<= 1
    for i in range(N):
        w[i] = (w[i] * INV_256) % Q
    return w


def poly_pointwise_mul(a: list[int], b: list[int]) -> list[int]:
    return [(a[i] * b[i]) % Q for i in range(N)]


def poly_add_mod(a: list[int], b: list[int]) -> list[int]:
    return [add_mod(mod_q(a[i]), mod_q(b[i])) for i in range(N)]


def poly_sub_mod(a: list[int], b: list[int]) -> list[int]:
    return [sub_mod(mod_q(a[i]), mod_q(b[i])) for i in range(N)]


def poly_norm_inf(poly: list[int]) -> int:
    return max(abs(center_mod(x)) for x in poly)


def vec_norm_inf(vec: list[list[int]]) -> int:
    return max((poly_norm_inf(p) for p in vec), default=0)


def power2_round(r: int) -> tuple[int, int]:
    r_plus = mod_q(r)
    r0 = r_plus & 0x1FFF
    if r0 > 4096:
        r0 -= 8192
    r1 = (r_plus - r0) >> 13
    return r1, r0


def decompose(r: int) -> tuple[int, int]:
    r_plus = mod_q(r)
    r0 = r_plus % TWO_GAMMA2
    if r0 > GAMMA2:
        r0 -= TWO_GAMMA2
    if r_plus - r0 == Q - 1:
        return 0, r0 - 1
    return (r_plus - r0) // TWO_GAMMA2, r0


def high_bits(r: int) -> int:
    return decompose(r)[0]


def low_bits(r: int) -> int:
    return decompose(r)[1]


def make_hint(z: int, r: int) -> int:
    return 1 if high_bits(r) != high_bits(r + z) else 0


def use_hint(h: int, r: int) -> int:
    r1, r0 = decompose(r)
    if h == 1:
        return ((r1 + 1) & 15) if r0 > 0 else ((r1 - 1 + 16) & 15)
    return r1


def shake256(parts: list[bytes], out_len: int) -> bytes:
    h = hashlib.shake_256()
    for part in parts:
        h.update(part)
    return h.digest(out_len)


def shake128(parts: list[bytes], out_len: int) -> bytes:
    h = hashlib.shake_128()
    for part in parts:
        h.update(part)
    return h.digest(out_len)


def rej_ntt_poly(p: Params, rho: bytes, col: int, row: int) -> list[int]:
    seed = rho + bytes([col & 0xFF, row & 0xFF])
    out_len = 840
    while True:
        buf = shake128([seed], out_len)
        poly = [0] * N
        j = 0
        pos = 0
        blen = len(buf)
        while j < N and pos + 2 < blen:
            b0 = buf[pos]
            b1 = buf[pos + 1]
            b2 = buf[pos + 2] & 0x7F
            pos += 3
            z = b0 | (b1 << 8) | (b2 << 16)
            if z < Q:
                poly[j] = z
                j += 1
        if j == N:
            return poly
        out_len += 504


def expand_a(p: Params, rho: bytes) -> list[list[list[int]]]:
    return [
        [rej_ntt_poly(p, rho, s, r) for s in range(p.l)]
        for r in range(p.k)
    ]


def rej_bounded_poly(p: Params, rho_prime: bytes, nonce: int) -> list[int]:
    seed = rho_prime + bytes([nonce & 0xFF, (nonce >> 8) & 0xFF])
    if p.eta == 4:
        out_len = 408
        while True:
            buf = shake256([seed], out_len)
            poly = [0] * N
            j = 0
            for byte in buf:
                if j >= N:
                    break
                z0 = byte & 0x0F
                z1 = byte >> 4
                if z0 < 9:
                    poly[j] = 4 - z0
                    j += 1
                if z1 < 9 and j < N:
                    poly[j] = 4 - z1
                    j += 1
            if j == N:
                return poly
            out_len += 272
    out_len = 272
    while True:
        buf = shake256([seed], out_len)
        poly = [0] * N
        j = 0
        for byte in buf:
            if j >= N:
                break
            z0 = byte & 0x0F
            z1 = byte >> 4
            if z0 < 15:
                poly[j] = 2 - (z0 % 5)
                j += 1
            if z1 < 15 and j < N:
                poly[j] = 2 - (z1 % 5)
                j += 1
        if j == N:
            return poly
        out_len += 136


def expand_s(p: Params, rho_prime: bytes) -> tuple[list[list[int]], list[list[int]]]:
    s1 = [rej_bounded_poly(p, rho_prime, r) for r in range(p.l)]
    s2 = [rej_bounded_poly(p, rho_prime, p.l + r) for r in range(p.k)]
    return s1, s2


def bit_unpack_gamma1(data: bytes, offset: int) -> list[int]:
    poly = [0] * N
    pos = offset
    for i in range(0, N, 2):
        b0 = data[pos]
        b1 = data[pos + 1]
        b2 = data[pos + 2]
        b3 = data[pos + 3]
        b4 = data[pos + 4]
        pos += 5
        v0 = b0 | (b1 << 8) | ((b2 & 0x0F) << 16)
        v1 = (b2 >> 4) | (b3 << 4) | (b4 << 12)
        poly[i] = GAMMA1 - v0
        poly[i + 1] = GAMMA1 - v1
    return poly


def bit_pack_gamma1(poly: list[int], out: bytearray, offset: int) -> None:
    pos = offset
    for i in range(0, N, 2):
        v0 = GAMMA1 - center_mod(poly[i])
        v1 = GAMMA1 - center_mod(poly[i + 1])
        out[pos] = v0 & 0xFF
        out[pos + 1] = (v0 >> 8) & 0xFF
        out[pos + 2] = ((v0 >> 16) & 0x0F) | ((v1 & 0x0F) << 4)
        out[pos + 3] = (v1 >> 4) & 0xFF
        out[pos + 4] = (v1 >> 12) & 0xFF
        pos += 5


def expand_mask(p: Params, rho_prime_prime: bytes, mu: int) -> list[list[int]]:
    y: list[list[int]] = []
    for r in range(p.l):
        idx = mu + r
        seed = rho_prime_prime + bytes([idx & 0xFF, (idx >> 8) & 0xFF])
        y.append(bit_unpack_gamma1(shake256([seed], 640), 0))
    return y


def sample_in_ball(p: Params, c_tilde: bytes) -> list[int]:
    out_len = 272
    while True:
        buf = shake256([c_tilde], out_len)
        c = [0] * N
        pos = 8
        sign_idx = 0
        ok = True
        for i in range(N - p.tau, N):
            j = 256
            while pos < len(buf):
                candidate = buf[pos]
                pos += 1
                if candidate <= i:
                    j = candidate
                    break
            if j == 256:
                ok = False
                break
            c[i] = c[j]
            sign_bit = (buf[sign_idx >> 3] >> (sign_idx & 7)) & 1
            sign_idx += 1
            c[j] = -1 if sign_bit == 1 else 1
        if ok:
            return c
        out_len += 272


def simple_bit_pack10(poly: list[int], out: bytearray, offset: int) -> None:
    pos = offset
    for i in range(0, N, 4):
        a = poly[i] & 0x3FF
        b = poly[i + 1] & 0x3FF
        c = poly[i + 2] & 0x3FF
        d = poly[i + 3] & 0x3FF
        out[pos] = a & 0xFF
        out[pos + 1] = ((a >> 8) | ((b & 0x3F) << 2)) & 0xFF
        out[pos + 2] = ((b >> 6) | ((c & 0x0F) << 4)) & 0xFF
        out[pos + 3] = ((c >> 4) | ((d & 0x03) << 6)) & 0xFF
        out[pos + 4] = (d >> 2) & 0xFF
        pos += 5


def simple_bit_unpack10(data: bytes, offset: int) -> list[int]:
    poly = [0] * N
    pos = offset
    for i in range(0, N, 4):
        b0 = data[pos]
        b1 = data[pos + 1]
        b2 = data[pos + 2]
        b3 = data[pos + 3]
        b4 = data[pos + 4]
        pos += 5
        poly[i] = (b0 | (b1 << 8)) & 0x3FF
        poly[i + 1] = ((b1 >> 2) | (b2 << 6)) & 0x3FF
        poly[i + 2] = ((b2 >> 4) | (b3 << 4)) & 0x3FF
        poly[i + 3] = ((b3 >> 6) | (b4 << 2)) & 0x3FF
    return poly


def bit_pack_eta(p: Params, poly: list[int], out: bytearray, offset: int) -> None:
    eta = p.eta
    if eta == 4:
        pos = offset
        for i in range(0, N, 2):
            v0 = eta - poly[i]
            v1 = eta - poly[i + 1]
            out[pos] = (v0 & 0x0F) | ((v1 & 0x0F) << 4)
            pos += 1
        return
    pos = offset
    for i in range(0, N, 8):
        v = [(eta - poly[i + j]) & 0x07 for j in range(8)]
        out[pos] = (v[0] | (v[1] << 3) | ((v[2] & 0x03) << 6)) & 0xFF
        out[pos + 1] = (
            (v[2] >> 2) | (v[3] << 1) | (v[4] << 4) | ((v[5] & 0x01) << 7)
        ) & 0xFF
        out[pos + 2] = ((v[5] >> 1) | (v[6] << 2) | (v[7] << 5)) & 0xFF
        pos += 3


def bit_unpack_eta(p: Params, data: bytes, offset: int) -> list[int]:
    eta = p.eta
    poly = [0] * N
    if eta == 4:
        pos = offset
        for i in range(0, N, 2):
            byte = data[pos]
            pos += 1
            poly[i] = eta - (byte & 0x0F)
            poly[i + 1] = eta - (byte >> 4)
        return poly
    pos = offset
    for i in range(0, N, 8):
        b0 = data[pos]
        b1 = data[pos + 1]
        b2 = data[pos + 2]
        pos += 3
        poly[i] = eta - (b0 & 0x07)
        poly[i + 1] = eta - ((b0 >> 3) & 0x07)
        poly[i + 2] = eta - (((b0 >> 6) | (b1 << 2)) & 0x07)
        poly[i + 3] = eta - ((b1 >> 1) & 0x07)
        poly[i + 4] = eta - ((b1 >> 4) & 0x07)
        poly[i + 5] = eta - (((b1 >> 7) | (b2 << 1)) & 0x07)
        poly[i + 6] = eta - ((b2 >> 2) & 0x07)
        poly[i + 7] = eta - ((b2 >> 5) & 0x07)
    return poly


def bit_pack_t0(poly: list[int], out: bytearray, offset: int) -> None:
    pos = offset
    for i in range(0, N, 8):
        t = [4096 - poly[i + j] for j in range(8)]
        out[pos] = t[0] & 0xFF
        out[pos + 1] = ((t[0] >> 8) | ((t[1] & 0x07) << 5)) & 0xFF
        out[pos + 2] = (t[1] >> 3) & 0xFF
        out[pos + 3] = ((t[1] >> 11) | ((t[2] & 0x3F) << 2)) & 0xFF
        out[pos + 4] = ((t[2] >> 6) | ((t[3] & 0x01) << 7)) & 0xFF
        out[pos + 5] = (t[3] >> 1) & 0xFF
        out[pos + 6] = ((t[3] >> 9) | ((t[4] & 0x0F) << 4)) & 0xFF
        out[pos + 7] = (t[4] >> 4) & 0xFF
        out[pos + 8] = ((t[4] >> 12) | ((t[5] & 0x7F) << 1)) & 0xFF
        out[pos + 9] = ((t[5] >> 7) | ((t[6] & 0x03) << 6)) & 0xFF
        out[pos + 10] = (t[6] >> 2) & 0xFF
        out[pos + 11] = ((t[6] >> 10) | ((t[7] & 0x1F) << 3)) & 0xFF
        out[pos + 12] = (t[7] >> 5) & 0xFF
        pos += 13


def bit_unpack_t0(data: bytes, offset: int) -> list[int]:
    poly = [0] * N
    pos = offset
    for i in range(0, N, 8):
        b = data[pos : pos + 13]
        pos += 13
        poly[i] = 4096 - ((b[0] | (b[1] << 8)) & 0x1FFF)
        poly[i + 1] = 4096 - (((b[1] >> 5) | (b[2] << 3) | (b[3] << 11)) & 0x1FFF)
        poly[i + 2] = 4096 - (((b[3] >> 2) | (b[4] << 6)) & 0x1FFF)
        poly[i + 3] = 4096 - (((b[4] >> 7) | (b[5] << 1) | (b[6] << 9)) & 0x1FFF)
        poly[i + 4] = 4096 - (((b[6] >> 4) | (b[7] << 4) | (b[8] << 12)) & 0x1FFF)
        poly[i + 5] = 4096 - (((b[8] >> 1) | (b[9] << 7)) & 0x1FFF)
        poly[i + 6] = 4096 - (((b[9] >> 6) | (b[10] << 2) | (b[11] << 10)) & 0x1FFF)
        poly[i + 7] = 4096 - (((b[11] >> 3) | (b[12] << 5)) & 0x1FFF)
    return poly


def w1_encode(p: Params, w1: list[list[int]]) -> bytes:
    out = bytearray(p.k * 128)
    pos = 0
    for i in range(p.k):
        poly = w1[i]
        for j in range(0, N, 2):
            out[pos] = (poly[j] & 0x0F) | ((poly[j + 1] & 0x0F) << 4)
            pos += 1
    return bytes(out)


def hint_bit_pack(p: Params, h: list[list[int]], out: bytearray, offset: int) -> None:
    out[offset : offset + p.omega + p.k] = bytes(p.omega + p.k)
    index = 0
    for i in range(p.k):
        hi = h[i]
        for j in range(N):
            if hi[j] == 1:
                out[offset + index] = j
                index += 1
        out[offset + p.omega + i] = index


def hint_bit_unpack(p: Params, data: bytes, offset: int) -> list[list[int]] | None:
    h: list[list[int]] = []
    index = 0
    for i in range(p.k):
        hi = [0] * N
        limit = data[offset + p.omega + i]
        if limit < index or limit > p.omega:
            return None
        first = index
        while index < limit:
            pos = data[offset + index]
            if index > first and pos <= data[offset + index - 1]:
                return None
            hi[pos] = 1
            index += 1
        h.append(hi)
    for i in range(index, p.omega):
        if data[offset + i] != 0:
            return None
    return h


def pk_encode(p: Params, rho: bytes, t1: list[list[int]]) -> bytes:
    out = bytearray(p.pk_bytes)
    out[:32] = rho
    offset = 32
    for i in range(p.k):
        simple_bit_pack10(t1[i], out, offset)
        offset += 320
    return bytes(out)


def pk_decode(p: Params, pk: bytes) -> tuple[bytes, list[list[int]]]:
    rho = pk[:32]
    t1: list[list[int]] = []
    offset = 32
    for _ in range(p.k):
        t1.append(simple_bit_unpack10(pk, offset))
        offset += 320
    return rho, t1


def sk_encode(
    p: Params,
    rho: bytes,
    k_key: bytes,
    tr: bytes,
    s1: list[list[int]],
    s2: list[list[int]],
    t0: list[list[int]],
) -> bytes:
    out = bytearray(p.sk_bytes)
    out[:32] = rho
    out[32:64] = k_key
    out[64:128] = tr
    eta_bytes = 128 if p.eta == 4 else 96
    offset = 128
    for i in range(p.l):
        bit_pack_eta(p, s1[i], out, offset)
        offset += eta_bytes
    for i in range(p.k):
        bit_pack_eta(p, s2[i], out, offset)
        offset += eta_bytes
    for i in range(p.k):
        bit_pack_t0(t0[i], out, offset)
        offset += 416
    return bytes(out)


def sk_decode(p: Params, sk: bytes):
    rho = sk[:32]
    k_key = sk[32:64]
    tr = sk[64:128]
    eta_bytes = 128 if p.eta == 4 else 96
    offset = 128
    s1: list[list[int]] = []
    for _ in range(p.l):
        s1.append(bit_unpack_eta(p, sk, offset))
        offset += eta_bytes
    s2: list[list[int]] = []
    for _ in range(p.k):
        s2.append(bit_unpack_eta(p, sk, offset))
        offset += eta_bytes
    t0: list[list[int]] = []
    for _ in range(p.k):
        t0.append(bit_unpack_t0(sk, offset))
        offset += 416
    return rho, k_key, tr, s1, s2, t0


def sig_encode(
    p: Params, c_tilde: bytes, z: list[list[int]], h: list[list[int]]
) -> bytes:
    out = bytearray(p.sig_bytes)
    out[: p.c_tilde_bytes] = c_tilde
    offset = p.c_tilde_bytes
    for i in range(p.l):
        bit_pack_gamma1(z[i], out, offset)
        offset += 640
    hint_bit_pack(p, h, out, offset)
    return bytes(out)


def sig_decode(p: Params, sig: bytes):
    c_tilde = sig[: p.c_tilde_bytes]
    z: list[list[int]] = []
    offset = p.c_tilde_bytes
    for _ in range(p.l):
        z.append(bit_unpack_gamma1(sig, offset))
        offset += 640
    h = hint_bit_unpack(p, sig, offset)
    return c_tilde, z, h


def mat_vec_mul_ntt(
    p: Params, a_hat: list[list[list[int]]], v_hat: list[list[int]]
) -> list[list[int]]:
    result: list[list[int]] = []
    for i in range(p.k):
        acc = [0] * N
        row = a_hat[i]
        for j in range(p.l):
            prod = poly_pointwise_mul(row[j], v_hat[j])
            for c in range(N):
                acc[c] = add_mod(acc[c], prod[c])
        result.append(acc)
    return result


def build_pure_message(message: bytes, context: bytes) -> bytes:
    if len(context) > 255:
        raise ValueError(
            f"FIPS 204 ML-DSA context string MUST NOT exceed 255 bytes (got {len(context)})"
        )
    return b"\x00" + bytes([len(context)]) + context + message


def keygen(p: Params, seed: bytes) -> tuple[bytes, bytes]:
    if len(seed) != 32:
        raise ValueError(f"{p.name} seed must be exactly 32 bytes")
    expanded = shake256([seed, bytes([p.k, p.l])], 128)
    rho = expanded[:32]
    rho_prime = expanded[32:96]
    k_key = expanded[96:128]
    a_hat = expand_a(p, rho)
    s1, s2 = expand_s(p, rho_prime)
    s1_hat = [ntt(x) for x in s1]
    as1_hat = mat_vec_mul_ntt(p, a_hat, s1_hat)
    t1: list[list[int]] = []
    t0: list[list[int]] = []
    for i in range(p.k):
        t_poly = poly_add_mod(inv_ntt(as1_hat[i]), s2[i])
        t1_poly = [0] * N
        t0_poly = [0] * N
        for j in range(N):
            hi, lo = power2_round(t_poly[j])
            t1_poly[j] = hi
            t0_poly[j] = lo
        t1.append(t1_poly)
        t0.append(t0_poly)
    public_key = pk_encode(p, rho, t1)
    tr = shake256([public_key], 64)
    secret_key = sk_encode(p, rho, k_key, tr, s1, s2, t0)
    return public_key, secret_key


def sign(
    p: Params, secret_key: bytes, message: bytes, context: bytes, rnd: bytes
) -> bytes:
    if len(secret_key) != p.sk_bytes:
        raise ValueError(
            f"Expected {p.sk_bytes}-byte {p.name} secret key, got {len(secret_key)}"
        )
    if len(rnd) != 32:
        raise ValueError(f"{p.name} signing randomness must be 32 bytes")
    m_prime = build_pure_message(message, context)
    rho, k_key, tr, s1, s2, t0 = sk_decode(p, secret_key)
    s1_hat = [ntt(x) for x in s1]
    s2_hat = [ntt(x) for x in s2]
    t0_hat = [ntt(x) for x in t0]
    a_hat = expand_a(p, rho)
    mu = shake256([tr, m_prime], 64)
    rho_prime_prime = shake256([k_key, rnd, mu], 64)
    kappa = 0
    max_kappa = 65535 - p.l
    while True:
        if kappa > max_kappa:
            raise ValueError(
                f"{p.name} signing exceeded maximum rejection iterations (corrupted secret key)"
            )
        y = expand_mask(p, rho_prime_prime, kappa)
        kappa += p.l
        y_hat = [ntt(x) for x in y]
        w_hat = mat_vec_mul_ntt(p, a_hat, y_hat)
        w = [inv_ntt(x) for x in w_hat]
        w1 = [[high_bits(x) for x in poly] for poly in w]
        c_tilde = shake256([mu, w1_encode(p, w1)], p.c_tilde_bytes)
        c = sample_in_ball(p, c_tilde)
        c_hat = ntt(c)
        z: list[list[int]] = []
        reject = False
        for i in range(p.l):
            cs1 = inv_ntt(poly_pointwise_mul(c_hat, s1_hat[i]))
            zi = [0] * N
            yi = y[i]
            for j in range(N):
                val = center_mod(yi[j] + cs1[j])
                if abs(val) >= GAMMA1 - p.beta:
                    reject = True
                    break
                zi[j] = val
            if reject:
                break
            z.append(zi)
        if reject:
            continue
        cs2: list[list[int]] = []
        w_minus_cs2: list[list[int]] = []
        for i in range(p.k):
            cs2i = inv_ntt(poly_pointwise_mul(c_hat, s2_hat[i]))
            cs2.append(cs2i)
            diff = poly_sub_mod(w[i], cs2i)
            w_minus_cs2.append(diff)
            for j in range(N):
                r0 = low_bits(diff[j])
                if abs(r0) >= GAMMA2 - p.beta:
                    reject = True
                    break
            if reject:
                break
        if reject:
            continue
        h: list[list[int]] = []
        hint_weight = 0
        for i in range(p.k):
            ct0i = inv_ntt(poly_pointwise_mul(c_hat, t0_hat[i]))
            hi = [0] * N
            diff = w_minus_cs2[i]
            for j in range(N):
                ct0_centered = center_mod(ct0i[j])
                if abs(ct0_centered) >= GAMMA2:
                    reject = True
                    break
                hint_bit = make_hint(-ct0_centered, diff[j] + ct0_centered)
                hi[j] = hint_bit
                hint_weight += hint_bit
            if reject or hint_weight > p.omega:
                reject = True
                break
            h.append(hi)
        if reject:
            continue
        return sig_encode(p, c_tilde, z, h)


def verify(
    p: Params,
    public_key: bytes,
    message: bytes,
    signature: bytes,
    context: bytes,
) -> bool:
    if (
        len(public_key) != p.pk_bytes
        or len(signature) != p.sig_bytes
        or len(context) > 255
    ):
        return False
    m_prime = build_pure_message(message, context)
    rho, t1 = pk_decode(p, public_key)
    c_tilde, z, h = sig_decode(p, signature)
    if h is None:
        return False
    if vec_norm_inf(z) >= GAMMA1 - p.beta:
        return False
    a_hat = expand_a(p, rho)
    tr = shake256([public_key], 64)
    mu = shake256([tr, m_prime], 64)
    c = sample_in_ball(p, c_tilde)
    c_hat = ntt(c)
    z_hat = [ntt(x) for x in z]
    az_hat = mat_vec_mul_ntt(p, a_hat, z_hat)
    w1_prime: list[list[int]] = []
    for i in range(p.k):
        t1_scaled = [(t1[i][j] << 13) % Q for j in range(N)]
        ct1_hat = poly_pointwise_mul(c_hat, ntt(t1_scaled))
        w_approx = inv_ntt(poly_sub_mod(az_hat[i], ct1_hat))
        hi = h[i]
        w1_prime.append(
            [use_hint(hi[j], w_approx[j]) for j in range(N)]
        )
    c_tilde_prime = shake256(
        [mu, w1_encode(p, w1_prime)], p.c_tilde_bytes
    )
    return hmac.compare_digest(c_tilde, c_tilde_prime)
