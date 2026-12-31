/**
 * NIST FIPS 204 ML-DSA-87 (Security Category 5 / CNSA 2.0) implementation with no third-party runtime dependencies
 * built exclusively on `node:crypto` (`shake128`, `shake256`, `randomBytes`, `timingSafeEqual`),
 * with automatic detection of native `node:crypto` `ml-dsa-87` support (Node.js >= 24.7 / OpenSSL >= 3.5).
 *
 * Parameter set: ML-DSA-87 (NIST Security Category 5, FIPS 204 Final, August 13, 2024)
 *   q = 8380417, n = 256, d = 13, tau = 60, lambda = 256
 *   gamma1 = 2^19 = 524288, gamma2 = (q - 1)/32 = 261888
 *   (k, l) = (8, 7), eta = 2, beta = 120, omega = 75
 *   pk = 2592 bytes, sk = 4896 bytes, sig = 4627 bytes
 *
 * SPDX-License-Identifier: MIT
 */

import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  timingSafeEqual,
  verify as nodeVerify,
} from "node:crypto";

export const ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
export const ML_DSA_87_SECRET_KEY_BYTES = 4896;
export const ML_DSA_87_SIGNATURE_BYTES = 4627;
export const ML_DSA_87_SEED_BYTES = 32;

const Q = 8380417;
const Q_HALF = (Q - 1) >> 1;
const N = 256;
const TAU = 60;
const C_TILDE_BYTES = 64; // lambda / 4 = 256 / 4
const GAMMA1 = 524288; // 2^19
const GAMMA2 = 261888; // (Q - 1) / 32
const TWO_GAMMA2 = 523776;
const K = 8;
const L = 7;
const ETA = 2;
const BETA = 120; // TAU * ETA
const OMEGA = 75;
const INV_256 = 8347681;
const ZETA_ROOT = 1753;

// RFC 9881 SPKI DER header for id-ml-dsa-87 (OID 2.16.840.1.101.3.4.3.19) wrapping 2592-byte raw pk
const ML_DSA_87_SPKI_HEADER = Uint8Array.from([
  0x30, 0x82, 0x0a, 0x32, // SEQUENCE (2610 bytes)
  0x30, 0x0b,             // SEQUENCE (11 bytes)
  0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13, // OID 2.16.840.1.101.3.4.3.19
  0x03, 0x82, 0x0a, 0x21, 0x00, // BIT STRING (2593 bytes: 0 unused bits + 2592-byte pk)
]);

let cachedNative87Support: boolean | null = null;

export function hasNativeMlDsa87(): boolean {
  if (cachedNative87Support !== null) return cachedNative87Support;
  try {
    (generateKeyPairSync as (type: string) => unknown)("ml-dsa-87");
    cachedNative87Support = true;
  } catch {
    cachedNative87Support = false;
  }
  return cachedNative87Support;
}

export function encodeMlDsa87Spki(rawPublicKey: Uint8Array): Uint8Array {
  if (rawPublicKey.length !== ML_DSA_87_PUBLIC_KEY_BYTES) {
    throw new RangeError(
      `Expected ${ML_DSA_87_PUBLIC_KEY_BYTES}-byte ML-DSA-87 public key, got ${rawPublicKey.length}`
    );
  }
  const out = new Uint8Array(ML_DSA_87_SPKI_HEADER.length + ML_DSA_87_PUBLIC_KEY_BYTES);
  out.set(ML_DSA_87_SPKI_HEADER, 0);
  out.set(rawPublicKey, ML_DSA_87_SPKI_HEADER.length);
  return out;
}

export function decodeMlDsa87Spki(spkiDer: Uint8Array): Uint8Array {
  const expectedLen = ML_DSA_87_SPKI_HEADER.length + ML_DSA_87_PUBLIC_KEY_BYTES;
  if (spkiDer.length !== expectedLen) {
    throw new RangeError(`Invalid ML-DSA-87 SPKI DER length: ${spkiDer.length}`);
  }
  for (let i = 0; i < ML_DSA_87_SPKI_HEADER.length; i++) {
    if (spkiDer[i] !== ML_DSA_87_SPKI_HEADER[i]) {
      throw new RangeError("Invalid ML-DSA-87 SPKI DER header or OID");
    }
  }
  return spkiDer.slice(ML_DSA_87_SPKI_HEADER.length);
}

// Modular & NTT Arithmetic
function modQ(a: number): number {
  const r = a % Q;
  return r < 0 ? r + Q : r;
}
function addMod(a: number, b: number): number {
  const s = a + b;
  return s >= Q ? s - Q : s;
}
function subMod(a: number, b: number): number {
  const d = a - b;
  return d < 0 ? d + Q : d;
}
function mulMod(a: number, b: number): number {
  return (a * b) % Q;
}
function centerMod(a: number): number {
  const r = modQ(a);
  return r > Q_HALF ? r - Q : r;
}
function powMod(base: number, exp: number): number {
  let result = 1;
  let b = modQ(base);
  let e = exp;
  while (e > 0) {
    if ((e & 1) === 1) result = mulMod(result, b);
    b = mulMod(b, b);
    e >>= 1;
  }
  return result;
}
function bitRev8(v: number): number {
  let r = 0;
  for (let i = 0; i < 8; i++) r = (r << 1) | ((v >> i) & 1);
  return r;
}

const ZETAS = new Int32Array(256);
for (let i = 0; i < 256; i++) {
  ZETAS[i] = powMod(ZETA_ROOT, bitRev8(i));
}

function ntt(poly: Int32Array): Int32Array {
  const w = new Int32Array(N);
  for (let i = 0; i < N; i++) w[i] = modQ(poly[i]!);
  let m = 0;
  for (let len = 128; len >= 1; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      m++;
      const z = ZETAS[m]!;
      for (let j = start; j < start + len; j++) {
        const t = mulMod(z, w[j + len]!);
        w[j + len] = subMod(w[j]!, t);
        w[j] = addMod(w[j]!, t);
      }
    }
  }
  return w;
}

function invNtt(poly: Int32Array): Int32Array {
  const w = new Int32Array(N);
  for (let i = 0; i < N; i++) w[i] = modQ(poly[i]!);
  let m = 256;
  for (let len = 1; len < N; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      m--;
      const z = subMod(0, ZETAS[m]!);
      for (let j = start; j < start + len; j++) {
        const t = w[j]!;
        w[j] = addMod(t, w[j + len]!);
        w[j + len] = mulMod(z, subMod(t, w[j + len]!));
      }
    }
  }
  for (let i = 0; i < N; i++) w[i] = mulMod(w[i]!, INV_256);
  return w;
}

function polyPointwiseMul(a: Int32Array, b: Int32Array): Int32Array {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) out[i] = mulMod(a[i]!, b[i]!);
  return out;
}
function polyAddMod(a: Int32Array, b: Int32Array): Int32Array {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) out[i] = addMod(modQ(a[i]!), modQ(b[i]!));
  return out;
}
function polySubMod(a: Int32Array, b: Int32Array): Int32Array {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) out[i] = subMod(modQ(a[i]!), modQ(b[i]!));
  return out;
}
function vecNormInf(vec: Int32Array[]): number {
  let max = 0;
  for (let i = 0; i < vec.length; i++) {
    const poly = vec[i]!;
    for (let j = 0; j < N; j++) {
      const v = Math.abs(centerMod(poly[j]!));
      if (v > max) max = v;
    }
  }
  return max;
}

function power2Round(r: number): [number, number] {
  const rPlus = modQ(r);
  let r0 = rPlus & 0x1fff;
  if (r0 > 4096) r0 -= 8192;
  return [(rPlus - r0) >> 13, r0];
}
function decompose(r: number): [number, number] {
  const rPlus = modQ(r);
  let r0 = rPlus % TWO_GAMMA2;
  if (r0 > GAMMA2) r0 -= TWO_GAMMA2;
  if (rPlus - r0 === Q - 1) return [0, r0 - 1];
  return [(rPlus - r0) / TWO_GAMMA2, r0];
}
function highBits(r: number): number {
  return decompose(r)[0];
}
function lowBits(r: number): number {
  return decompose(r)[1];
}
function makeHint(z: number, r: number): number {
  return highBits(r) !== highBits(r + z) ? 1 : 0;
}
function useHint(h: number, r: number): number {
  const [r1, r0] = decompose(r);
  if (h === 1) return r0 > 0 ? (r1 + 1) & 15 : (r1 - 1 + 16) & 15;
  return r1;
}

function shake256(parts: Uint8Array[], outputLength: number): Uint8Array {
  const hash = createHash("shake256", { outputLength });
  for (const part of parts) hash.update(part);
  return new Uint8Array(hash.digest());
}
function shake128(parts: Uint8Array[], outputLength: number): Uint8Array {
  const hash = createHash("shake128", { outputLength });
  for (const part of parts) hash.update(part);
  return new Uint8Array(hash.digest());
}

function rejNttPoly(rho: Uint8Array, col: number, row: number): Int32Array {
  const seed = new Uint8Array(34);
  seed.set(rho, 0);
  seed[32] = col & 0xff;
  seed[33] = row & 0xff;
  let outLen = 840;
  for (;;) {
    const buf = shake128([seed], outLen);
    const poly = new Int32Array(N);
    let j = 0;
    let pos = 0;
    while (j < N && pos + 2 < buf.length) {
      const z = buf[pos]! | (buf[pos + 1]! << 8) | ((buf[pos + 2]! & 0x7f) << 16);
      pos += 3;
      if (z < Q) poly[j++] = z;
    }
    if (j === N) return poly;
    outLen += 504;
  }
}

function expandA(rho: Uint8Array): Int32Array[][] {
  const matrix: Int32Array[][] = new Array(K);
  for (let r = 0; r < K; r++) {
    const row: Int32Array[] = new Array(L);
    for (let s = 0; s < L; s++) row[s] = rejNttPoly(rho, s, r);
    matrix[r] = row;
  }
  return matrix;
}

// FIPS 204 Algorithm 15 (eta = 2): CoeffFromHalfByte(b) -> 2 - (b mod 5) for b < 15
function rejBoundedPolyEta2(rhoPrime: Uint8Array, nonce: number): Int32Array {
  const seed = new Uint8Array(66);
  seed.set(rhoPrime, 0);
  seed[64] = nonce & 0xff;
  seed[65] = (nonce >> 8) & 0xff;
  let outLen = 272; // 2 SHAKE256 blocks
  for (;;) {
    const buf = shake256([seed], outLen);
    const poly = new Int32Array(N);
    let j = 0;
    for (let i = 0; i < buf.length && j < N; i++) {
      const byte = buf[i]!;
      const z0 = byte & 0x0f;
      const z1 = byte >> 4;
      if (z0 < 15) poly[j++] = ETA - (z0 % 5);
      if (z1 < 15 && j < N) poly[j++] = ETA - (z1 % 5);
    }
    if (j === N) return poly;
    outLen += 136;
  }
}

function expandS(rhoPrime: Uint8Array): { s1: Int32Array[]; s2: Int32Array[] } {
  const s1: Int32Array[] = new Array(L);
  const s2: Int32Array[] = new Array(K);
  for (let r = 0; r < L; r++) s1[r] = rejBoundedPolyEta2(rhoPrime, r);
  for (let r = 0; r < K; r++) s2[r] = rejBoundedPolyEta2(rhoPrime, L + r);
  return { s1, s2 };
}

function bitUnpackGamma1(bytes: Uint8Array, offset: number): Int32Array {
  const poly = new Int32Array(N);
  let p = offset;
  for (let i = 0; i < N; i += 2) {
    const b0 = bytes[p]!;
    const b1 = bytes[p + 1]!;
    const b2 = bytes[p + 2]!;
    const b3 = bytes[p + 3]!;
    const b4 = bytes[p + 4]!;
    p += 5;
    poly[i] = GAMMA1 - (b0 | (b1 << 8) | ((b2 & 0x0f) << 16));
    poly[i + 1] = GAMMA1 - ((b2 >> 4) | (b3 << 4) | (b4 << 12));
  }
  return poly;
}

function bitPackGamma1(poly: Int32Array, out: Uint8Array, offset: number): void {
  let p = offset;
  for (let i = 0; i < N; i += 2) {
    const v0 = GAMMA1 - centerMod(poly[i]!);
    const v1 = GAMMA1 - centerMod(poly[i + 1]!);
    out[p] = v0 & 0xff;
    out[p + 1] = (v0 >> 8) & 0xff;
    out[p + 2] = ((v0 >> 16) & 0x0f) | ((v1 & 0x0f) << 4);
    out[p + 3] = (v1 >> 4) & 0xff;
    out[p + 4] = (v1 >> 12) & 0xff;
    p += 5;
  }
}

function expandMask(rhoPrimePrime: Uint8Array, mu: number): Int32Array[] {
  const y: Int32Array[] = new Array(L);
  const seed = new Uint8Array(66);
  seed.set(rhoPrimePrime, 0);
  for (let r = 0; r < L; r++) {
    const idx = mu + r;
    seed[64] = idx & 0xff;
    seed[65] = (idx >> 8) & 0xff;
    y[r] = bitUnpackGamma1(shake256([seed], 640), 0);
  }
  return y;
}

function sampleInBall(cTilde: Uint8Array): Int32Array {
  let outLen = 272;
  for (;;) {
    const buf = shake256([cTilde], outLen);
    const c = new Int32Array(N);
    let pos = 8;
    let signIdx = 0;
    let ok = true;
    for (let i = N - TAU; i < N; i++) {
      let j = 256;
      while (pos < buf.length) {
        const candidate = buf[pos++]!;
        if (candidate <= i) {
          j = candidate;
          break;
        }
      }
      if (j === 256) {
        ok = false;
        break;
      }
      c[i] = c[j]!;
      const signBit = (buf[signIdx >> 3]! >> (signIdx & 7)) & 1;
      signIdx++;
      c[j] = signBit === 1 ? -1 : 1;
    }
    if (ok) return c;
    outLen += 272;
  }
}

function simpleBitPack10(poly: Int32Array, out: Uint8Array, offset: number): void {
  let p = offset;
  for (let i = 0; i < N; i += 4) {
    const a = poly[i]! & 0x3ff;
    const b = poly[i + 1]! & 0x3ff;
    const c = poly[i + 2]! & 0x3ff;
    const d = poly[i + 3]! & 0x3ff;
    out[p] = a & 0xff;
    out[p + 1] = ((a >> 8) | ((b & 0x3f) << 2)) & 0xff;
    out[p + 2] = ((b >> 6) | ((c & 0x0f) << 4)) & 0xff;
    out[p + 3] = ((c >> 4) | ((d & 0x03) << 6)) & 0xff;
    out[p + 4] = (d >> 2) & 0xff;
    p += 5;
  }
}

function simpleBitUnpack10(bytes: Uint8Array, offset: number): Int32Array {
  const poly = new Int32Array(N);
  let p = offset;
  for (let i = 0; i < N; i += 4) {
    const b0 = bytes[p]!;
    const b1 = bytes[p + 1]!;
    const b2 = bytes[p + 2]!;
    const b3 = bytes[p + 3]!;
    const b4 = bytes[p + 4]!;
    p += 5;
    poly[i] = (b0 | (b1 << 8)) & 0x3ff;
    poly[i + 1] = ((b1 >> 2) | (b2 << 6)) & 0x3ff;
    poly[i + 2] = ((b2 >> 4) | (b3 << 4)) & 0x3ff;
    poly[i + 3] = ((b3 >> 6) | (b4 << 2)) & 0x3ff;
  }
  return poly;
}

// 3-bit packing for eta = 2 (8 coeffs -> 3 bytes, 96 bytes/poly)
function bitPackEta2(poly: Int32Array, out: Uint8Array, offset: number): void {
  let p = offset;
  for (let i = 0; i < N; i += 8) {
    const v0 = (ETA - poly[i]!) & 0x07;
    const v1 = (ETA - poly[i + 1]!) & 0x07;
    const v2 = (ETA - poly[i + 2]!) & 0x07;
    const v3 = (ETA - poly[i + 3]!) & 0x07;
    const v4 = (ETA - poly[i + 4]!) & 0x07;
    const v5 = (ETA - poly[i + 5]!) & 0x07;
    const v6 = (ETA - poly[i + 6]!) & 0x07;
    const v7 = (ETA - poly[i + 7]!) & 0x07;
    out[p] = (v0 | (v1 << 3) | ((v2 & 0x03) << 6)) & 0xff;
    out[p + 1] = ((v2 >> 2) | (v3 << 1) | (v4 << 4) | ((v5 & 0x01) << 7)) & 0xff;
    out[p + 2] = ((v5 >> 1) | (v6 << 2) | (v7 << 5)) & 0xff;
    p += 3;
  }
}

function bitUnpackEta2(bytes: Uint8Array, offset: number): Int32Array {
  const poly = new Int32Array(N);
  let p = offset;
  for (let i = 0; i < N; i += 8) {
    const b0 = bytes[p]!;
    const b1 = bytes[p + 1]!;
    const b2 = bytes[p + 2]!;
    p += 3;
    poly[i] = ETA - (b0 & 0x07);
    poly[i + 1] = ETA - ((b0 >> 3) & 0x07);
    poly[i + 2] = ETA - (((b0 >> 6) | (b1 << 2)) & 0x07);
    poly[i + 3] = ETA - ((b1 >> 1) & 0x07);
    poly[i + 4] = ETA - ((b1 >> 4) & 0x07);
    poly[i + 5] = ETA - (((b1 >> 7) | (b2 << 1)) & 0x07);
    poly[i + 6] = ETA - ((b2 >> 2) & 0x07);
    poly[i + 7] = ETA - ((b2 >> 5) & 0x07);
  }
  return poly;
}

function bitPackT0(poly: Int32Array, out: Uint8Array, offset: number): void {
  let p = offset;
  for (let i = 0; i < N; i += 8) {
    const t0 = 4096 - poly[i]!;
    const t1 = 4096 - poly[i + 1]!;
    const t2 = 4096 - poly[i + 2]!;
    const t3 = 4096 - poly[i + 3]!;
    const t4 = 4096 - poly[i + 4]!;
    const t5 = 4096 - poly[i + 5]!;
    const t6 = 4096 - poly[i + 6]!;
    const t7 = 4096 - poly[i + 7]!;
    out[p] = t0 & 0xff;
    out[p + 1] = ((t0 >> 8) | ((t1 & 0x07) << 5)) & 0xff;
    out[p + 2] = (t1 >> 3) & 0xff;
    out[p + 3] = ((t1 >> 11) | ((t2 & 0x3f) << 2)) & 0xff;
    out[p + 4] = ((t2 >> 6) | ((t3 & 0x01) << 7)) & 0xff;
    out[p + 5] = (t3 >> 1) & 0xff;
    out[p + 6] = ((t3 >> 9) | ((t4 & 0x0f) << 4)) & 0xff;
    out[p + 7] = (t4 >> 4) & 0xff;
    out[p + 8] = ((t4 >> 12) | ((t5 & 0x7f) << 1)) & 0xff;
    out[p + 9] = ((t5 >> 7) | ((t6 & 0x03) << 6)) & 0xff;
    out[p + 10] = (t6 >> 2) & 0xff;
    out[p + 11] = ((t6 >> 10) | ((t7 & 0x1f) << 3)) & 0xff;
    out[p + 12] = (t7 >> 5) & 0xff;
    p += 13;
  }
}

function bitUnpackT0(bytes: Uint8Array, offset: number): Int32Array {
  const poly = new Int32Array(N);
  let p = offset;
  for (let i = 0; i < N; i += 8) {
    const b0 = bytes[p]!;
    const b1 = bytes[p + 1]!;
    const b2 = bytes[p + 2]!;
    const b3 = bytes[p + 3]!;
    const b4 = bytes[p + 4]!;
    const b5 = bytes[p + 5]!;
    const b6 = bytes[p + 6]!;
    const b7 = bytes[p + 7]!;
    const b8 = bytes[p + 8]!;
    const b9 = bytes[p + 9]!;
    const b10 = bytes[p + 10]!;
    const b11 = bytes[p + 11]!;
    const b12 = bytes[p + 12]!;
    p += 13;
    poly[i] = 4096 - ((b0 | (b1 << 8)) & 0x1fff);
    poly[i + 1] = 4096 - (((b1 >> 5) | (b2 << 3) | (b3 << 11)) & 0x1fff);
    poly[i + 2] = 4096 - (((b3 >> 2) | (b4 << 6)) & 0x1fff);
    poly[i + 3] = 4096 - (((b4 >> 7) | (b5 << 1) | (b6 << 9)) & 0x1fff);
    poly[i + 4] = 4096 - (((b6 >> 4) | (b7 << 4) | (b8 << 12)) & 0x1fff);
    poly[i + 5] = 4096 - (((b8 >> 1) | (b9 << 7)) & 0x1fff);
    poly[i + 6] = 4096 - (((b9 >> 6) | (b10 << 2) | (b11 << 10)) & 0x1fff);
    poly[i + 7] = 4096 - (((b11 >> 3) | (b12 << 5)) & 0x1fff);
  }
  return poly;
}

function w1Encode(w1: Int32Array[]): Uint8Array {
  const out = new Uint8Array(K * 128);
  let p = 0;
  for (let i = 0; i < K; i++) {
    const poly = w1[i]!;
    for (let j = 0; j < N; j += 2) {
      out[p++] = (poly[j]! & 0x0f) | ((poly[j + 1]! & 0x0f) << 4);
    }
  }
  return out;
}

function hintBitPack(h: Uint8Array[], out: Uint8Array, offset: number): void {
  out.fill(0, offset, offset + OMEGA + K);
  let index = 0;
  for (let i = 0; i < K; i++) {
    const hi = h[i]!;
    for (let j = 0; j < N; j++) {
      if (hi[j] === 1) out[offset + index++] = j;
    }
    out[offset + OMEGA + i] = index;
  }
}

function hintBitUnpack(bytes: Uint8Array, offset: number): Uint8Array[] | null {
  const h: Uint8Array[] = new Array(K);
  let index = 0;
  for (let i = 0; i < K; i++) {
    const hi = new Uint8Array(N);
    const limit = bytes[offset + OMEGA + i]!;
    if (limit < index || limit > OMEGA) return null;
    const first = index;
    while (index < limit) {
      const pos = bytes[offset + index]!;
      if (index > first && pos <= bytes[offset + index - 1]!) return null;
      hi[pos] = 1;
      index++;
    }
    h[i] = hi;
  }
  for (let i = index; i < OMEGA; i++) {
    if (bytes[offset + i] !== 0) return null;
  }
  return h;
}

function pkEncode(rho: Uint8Array, t1: Int32Array[]): Uint8Array {
  const pk = new Uint8Array(ML_DSA_87_PUBLIC_KEY_BYTES);
  pk.set(rho, 0);
  let offset = 32;
  for (let i = 0; i < K; i++) {
    simpleBitPack10(t1[i]!, pk, offset);
    offset += 320;
  }
  return pk;
}

function pkDecode(pk: Uint8Array): { rho: Uint8Array; t1: Int32Array[] } {
  const rho = pk.slice(0, 32);
  const t1: Int32Array[] = new Array(K);
  let offset = 32;
  for (let i = 0; i < K; i++) {
    t1[i] = simpleBitUnpack10(pk, offset);
    offset += 320;
  }
  return { rho, t1 };
}

function skEncode(
  rho: Uint8Array,
  KKey: Uint8Array,
  tr: Uint8Array,
  s1: Int32Array[],
  s2: Int32Array[],
  t0: Int32Array[]
): Uint8Array {
  const sk = new Uint8Array(ML_DSA_87_SECRET_KEY_BYTES);
  sk.set(rho, 0);
  sk.set(KKey, 32);
  sk.set(tr, 64);
  let offset = 128;
  for (let i = 0; i < L; i++) {
    bitPackEta2(s1[i]!, sk, offset);
    offset += 96;
  }
  for (let i = 0; i < K; i++) {
    bitPackEta2(s2[i]!, sk, offset);
    offset += 96;
  }
  for (let i = 0; i < K; i++) {
    bitPackT0(t0[i]!, sk, offset);
    offset += 416;
  }
  return sk;
}

function skDecode(sk: Uint8Array): {
  rho: Uint8Array;
  KKey: Uint8Array;
  tr: Uint8Array;
  s1: Int32Array[];
  s2: Int32Array[];
  t0: Int32Array[];
} {
  const rho = sk.slice(0, 32);
  const KKey = sk.slice(32, 64);
  const tr = sk.slice(64, 128);
  let offset = 128;
  const s1: Int32Array[] = new Array(L);
  for (let i = 0; i < L; i++) {
    s1[i] = bitUnpackEta2(sk, offset);
    offset += 96;
  }
  const s2: Int32Array[] = new Array(K);
  for (let i = 0; i < K; i++) {
    s2[i] = bitUnpackEta2(sk, offset);
    offset += 96;
  }
  const t0: Int32Array[] = new Array(K);
  for (let i = 0; i < K; i++) {
    t0[i] = bitUnpackT0(sk, offset);
    offset += 416;
  }
  return { rho, KKey, tr, s1, s2, t0 };
}

function sigEncode(cTilde: Uint8Array, z: Int32Array[], h: Uint8Array[]): Uint8Array {
  const sig = new Uint8Array(ML_DSA_87_SIGNATURE_BYTES);
  sig.set(cTilde, 0);
  let offset = C_TILDE_BYTES;
  for (let i = 0; i < L; i++) {
    bitPackGamma1(z[i]!, sig, offset);
    offset += 640;
  }
  hintBitPack(h, sig, offset);
  return sig;
}

function sigDecode(sig: Uint8Array): { cTilde: Uint8Array; z: Int32Array[]; h: Uint8Array[] | null } {
  const cTilde = sig.slice(0, C_TILDE_BYTES);
  const z: Int32Array[] = new Array(L);
  let offset = C_TILDE_BYTES;
  for (let i = 0; i < L; i++) {
    z[i] = bitUnpackGamma1(sig, offset);
    offset += 640;
  }
  const h = hintBitUnpack(sig, offset);
  return { cTilde, z, h };
}

function matVecMulNtt(aHat: Int32Array[][], vHat: Int32Array[]): Int32Array[] {
  const result: Int32Array[] = new Array(K);
  for (let i = 0; i < K; i++) {
    const acc = new Int32Array(N);
    const row = aHat[i]!;
    for (let j = 0; j < L; j++) {
      const prod = polyPointwiseMul(row[j]!, vHat[j]!);
      for (let c = 0; c < N; c++) acc[c] = addMod(acc[c]!, prod[c]!);
    }
    result[i] = acc;
  }
  return result;
}

function buildPureMessage(message: Uint8Array, context: Uint8Array): Uint8Array {
  if (context.length > 255) {
    throw new RangeError(`FIPS 204 ML-DSA context string MUST NOT exceed 255 bytes (got ${context.length})`);
  }
  const mPrime = new Uint8Array(2 + context.length + message.length);
  mPrime[0] = 0x00;
  mPrime[1] = context.length;
  mPrime.set(context, 2);
  mPrime.set(message, 2 + context.length);
  return mPrime;
}

export interface MlDsa87KeyPair {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
  readonly seed?: Uint8Array;
}

export interface MlDsa87SignOptions {
  readonly context?: Uint8Array;
  readonly rnd?: Uint8Array;
}

/**
 * FIPS 204 Algorithm 1 & 6: ML-DSA-87 Key Generation.
 */
export function mlDsa87KeyGen(seed?: Uint8Array): MlDsa87KeyPair {
  const xi = seed !== undefined ? new Uint8Array(seed) : new Uint8Array(randomBytes(ML_DSA_87_SEED_BYTES));
  if (xi.length !== ML_DSA_87_SEED_BYTES) {
    throw new RangeError(`ML-DSA-87 seed must be exactly ${ML_DSA_87_SEED_BYTES} bytes`);
  }

  const expanded = shake256([xi, Uint8Array.from([K, L])], 128);
  const rho = expanded.slice(0, 32);
  const rhoPrime = expanded.slice(32, 96);
  const KKey = expanded.slice(96, 128);

  const aHat = expandA(rho);
  const { s1, s2 } = expandS(rhoPrime);
  const s1Hat = s1.map(ntt);
  const as1Hat = matVecMulNtt(aHat, s1Hat);

  const t1: Int32Array[] = new Array(K);
  const t0: Int32Array[] = new Array(K);
  for (let i = 0; i < K; i++) {
    const tPoly = polyAddMod(invNtt(as1Hat[i]!), s2[i]!);
    const t1Poly = new Int32Array(N);
    const t0Poly = new Int32Array(N);
    for (let j = 0; j < N; j++) {
      const [hi, lo] = power2Round(tPoly[j]!);
      t1Poly[j] = hi;
      t0Poly[j] = lo;
    }
    t1[i] = t1Poly;
    t0[i] = t0Poly;
  }

  const publicKey = pkEncode(rho, t1);
  const tr = shake256([publicKey], 64);
  const secretKey = skEncode(rho, KKey, tr, s1, s2, t0);
  return { publicKey, secretKey, seed: xi };
}

/**
 * FIPS 204 Algorithm 2 & 7: Pure ML-DSA-87 Signing (with rejection bound & heap zeroization).
 */
export function mlDsa87Sign(
  secretKey: Uint8Array,
  message: Uint8Array,
  options: MlDsa87SignOptions = {}
): Uint8Array {
  if (secretKey.length !== ML_DSA_87_SECRET_KEY_BYTES) {
    throw new RangeError(`Expected ${ML_DSA_87_SECRET_KEY_BYTES}-byte ML-DSA-87 secret key, got ${secretKey.length}`);
  }
  const context = options.context ?? new Uint8Array(0);
  const mPrime = buildPureMessage(message, context);
  const rnd = options.rnd ?? new Uint8Array(randomBytes(32));
  if (rnd.length !== 32) {
    throw new RangeError(`ML-DSA-87 signing randomness must be 32 bytes, got ${rnd.length}`);
  }

  const { rho, KKey, tr, s1, s2, t0 } = skDecode(secretKey);
  const s1Hat = s1.map(ntt);
  const s2Hat = s2.map(ntt);
  const t0Hat = t0.map(ntt);
  const aHat = expandA(rho);

  const mu = shake256([tr, mPrime], 64);
  const rhoPrimePrime = shake256([KKey, rnd, mu], 64);

  let kappa = 0;
  const MAX_KAPPA = 65535 - L;
  try {
    for (;;) {
      if (kappa > MAX_KAPPA) {
        throw new Error("ML-DSA-87 signing exceeded maximum rejection iterations");
      }
      const y = expandMask(rhoPrimePrime, kappa);
      kappa += L;

      const w = matVecMulNtt(aHat, y.map(ntt)).map(invNtt);
      const w1: Int32Array[] = new Array(K);
      for (let i = 0; i < K; i++) {
        const w1Poly = new Int32Array(N);
        const wi = w[i]!;
        for (let j = 0; j < N; j++) w1Poly[j] = highBits(wi[j]!);
        w1[i] = w1Poly;
      }

      const cTilde = shake256([mu, w1Encode(w1)], C_TILDE_BYTES);
      const cHat = ntt(sampleInBall(cTilde));

      const z: Int32Array[] = new Array(L);
      let reject = false;
      for (let i = 0; i < L; i++) {
        const cs1 = invNtt(polyPointwiseMul(cHat, s1Hat[i]!));
        const zi = new Int32Array(N);
        const yi = y[i]!;
        for (let j = 0; j < N; j++) {
          const val = centerMod(yi[j]! + cs1[j]!);
          if (Math.abs(val) >= GAMMA1 - BETA) {
            reject = true;
            break;
          }
          zi[j] = val;
        }
        if (reject) break;
        z[i] = zi;
      }
      if (reject) {
        for (const p of y) p.fill(0);
        continue;
      }

      const wMinusCs2: Int32Array[] = new Array(K);
      for (let i = 0; i < K; i++) {
        const cs2i = invNtt(polyPointwiseMul(cHat, s2Hat[i]!));
        const diff = polySubMod(w[i]!, cs2i);
        wMinusCs2[i] = diff;
        for (let j = 0; j < N; j++) {
          if (Math.abs(lowBits(diff[j]!)) >= GAMMA2 - BETA) {
            reject = true;
            break;
          }
        }
        if (reject) break;
      }
      if (reject) {
        for (const p of y) p.fill(0);
        continue;
      }

      const h: Uint8Array[] = new Array(K);
      let hintWeight = 0;
      for (let i = 0; i < K; i++) {
        const ct0i = invNtt(polyPointwiseMul(cHat, t0Hat[i]!));
        const hi = new Uint8Array(N);
        const diff = wMinusCs2[i]!;
        for (let j = 0; j < N; j++) {
          const ct0Centered = centerMod(ct0i[j]!);
          if (Math.abs(ct0Centered) >= GAMMA2) {
            reject = true;
            break;
          }
          const bit = makeHint(-ct0Centered, diff[j]! + ct0Centered);
          hi[j] = bit;
          hintWeight += bit;
        }
        if (reject || hintWeight > OMEGA) {
          reject = true;
          break;
        }
        h[i] = hi;
      }
      if (reject) {
        for (const p of y) p.fill(0);
        continue;
      }

      for (const p of y) p.fill(0);
      return sigEncode(cTilde, z, h);
    }
  } finally {
    KKey.fill(0);
    rhoPrimePrime.fill(0);
    for (const p of s1) p.fill(0);
    for (const p of s2) p.fill(0);
    for (const p of t0) p.fill(0);
    for (const p of s1Hat) p.fill(0);
    for (const p of s2Hat) p.fill(0);
    for (const p of t0Hat) p.fill(0);
  }
}

/**
 * FIPS 204 Algorithm 3 & 8: Pure ML-DSA-87 Verification.
 */
export function mlDsa87Verify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  context: Uint8Array = new Uint8Array(0)
): boolean {
  if (
    publicKey.length !== ML_DSA_87_PUBLIC_KEY_BYTES ||
    signature.length !== ML_DSA_87_SIGNATURE_BYTES ||
    context.length > 255
  ) {
    return false;
  }

  if (hasNativeMlDsa87() && context.length === 0) {
    try {
      const keyObj = createPublicKey({
        key: Buffer.from(encodeMlDsa87Spki(publicKey)),
        format: "der",
        type: "spki",
      });
      return nodeVerify(null, message, keyObj, signature);
    } catch {
      return false;
    }
  }

  const mPrime = buildPureMessage(message, context);
  const { rho, t1 } = pkDecode(publicKey);
  const { cTilde, z, h } = sigDecode(signature);
  if (h === null) return false;
  if (vecNormInf(z) >= GAMMA1 - BETA) return false;

  const aHat = expandA(rho);
  const tr = shake256([publicKey], 64);
  const mu = shake256([tr, mPrime], 64);
  const cHat = ntt(sampleInBall(cTilde));
  const azHat = matVecMulNtt(aHat, z.map(ntt));

  const w1Prime: Int32Array[] = new Array(K);
  for (let i = 0; i < K; i++) {
    const t1Scaled = new Int32Array(N);
    const t1i = t1[i]!;
    for (let j = 0; j < N; j++) t1Scaled[j] = (t1i[j]! << 13) % Q;
    const ct1Hat = polyPointwiseMul(cHat, ntt(t1Scaled));
    const wApprox = invNtt(polySubMod(azHat[i]!, ct1Hat));
    const w1i = new Int32Array(N);
    const hi = h[i]!;
    for (let j = 0; j < N; j++) w1i[j] = useHint(hi[j]!, wApprox[j]!);
    w1Prime[i] = w1i;
  }

  const cTildePrime = shake256([mu, w1Encode(w1Prime)], C_TILDE_BYTES);
  return timingSafeEqual(cTilde, cTildePrime);
}
