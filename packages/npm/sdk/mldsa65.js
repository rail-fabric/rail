// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

// Pure JavaScript FIPS 204 ML-DSA-65 verification (verify-only) using
// OpenSSL SHAKE128/SHAKE256 exposed by node:crypto. No external dependencies.

import { createHash } from 'node:crypto';

const Q = 8380417;
const N = 256;
const D = 13;
const K = 6;
const L = 5;
const ETA = 4;
const TAU = 49;
const BETA = TAU * ETA; // 196
const GAMMA1 = 1 << 19;
const GAMMA2 = (Q - 1) / 32; // 261888
const OMEGA = 55;
const CTILDE_BYTES = 48;
const PK_BYTES = 32 + K * 320;
const SIG_BYTES = CTILDE_BYTES + L * 640 + OMEGA + K;
const ROOT = 1753; // primitive 512th root of unity
const N_INV = modPow(N, Q - 2);

function modPow(base, exp) {
  let result = 1n;
  let b = BigInt(base) % BigInt(Q);
  let e = BigInt(exp);
  const q = BigInt(Q);
  while (e > 0n) {
    if (e & 1n) result = (result * b) % q;
    b = (b * b) % q;
    e >>= 1n;
  }
  return Number(result);
}

function bitRev8(x) {
  let r = 0;
  for (let i = 0; i < 8; i++) {
    r = (r << 1) | ((x >> i) & 1);
  }
  return r;
}

const ZETAS = new Int32Array(N);
for (let i = 0; i < N; i++) {
  ZETAS[i] = modPow(ROOT, bitRev8(i));
}

function mod(a) {
  const r = a % Q;
  return r < 0 ? r + Q : r;
}

function ntt(a) {
  let k = 0;
  for (let len = 128; len > 0; len >>= 1) {
    for (let start = 0; start < N; start += len << 1) {
      k++;
      const zeta = ZETAS[k];
      for (let j = start; j < start + len; j++) {
        const t = (zeta * a[j + len]) % Q;
        const aj = a[j];
        a[j + len] = mod(aj - t);
        a[j] = mod(aj + t);
      }
    }
  }
}

function intt(a) {
  let k = N;
  for (let len = 1; len < N; len <<= 1) {
    for (let start = 0; start < N; start += len << 1) {
      k--;
      const zeta = Q - ZETAS[k];
      for (let j = start; j < start + len; j++) {
        const t = a[j];
        const u = a[j + len];
        a[j] = mod(t + u);
        a[j + len] = mod((t - u) * zeta);
      }
    }
  }
  for (let i = 0; i < N; i++) {
    a[i] = (a[i] * N_INV) % Q;
  }
}

function shake128(bytes, outLen) {
  return createHash('shake128', { outputLength: outLen }).update(bytes).digest();
}

function shake256(bytes, outLen) {
  return createHash('shake256', { outputLength: outLen }).update(bytes).digest();
}

function rejNTTPoly(seed) {
  // seed is 34 bytes: rho || s || r
  const out = new Int32Array(N);
  const stream = shake128(seed, 2048);
  let pos = 0;
  let count = 0;
  while (count < N && pos + 3 <= stream.length) {
    const t = stream[pos] | (stream[pos + 1] << 8) | ((stream[pos + 2] & 0x7f) << 16);
    pos += 3;
    if (t < Q) {
      out[count++] = t;
    }
  }
  if (count !== N) throw new Error('rejection sampling exhausted');
  return out;
}

function expandA(rho) {
  // A[r][s] = RejNTTPoly(rho || s || r), r in 0..K-1, s in 0..L-1.
  const mat = new Array(K * L);
  for (let r = 0; r < K; r++) {
    for (let s = 0; s < L; s++) {
      const seed = Buffer.allocUnsafe(34);
      seed.set(rho, 0);
      seed[32] = s;
      seed[33] = r;
      mat[r * L + s] = rejNTTPoly(seed);
    }
  }
  return mat;
}

function bitUnpack(bytes, offset, coeffs, bits) {
  // FIPS 204 BitUnpack: little-endian bit order within the byte stream.
  let bitPos = 0;
  const mask = (1 << bits) - 1;
  for (let i = 0; i < coeffs.length; i++) {
    let v = 0;
    for (let b = 0; b < bits; b++) {
      const byteIndex = offset + ((bitPos + b) >> 3);
      const bit = (bytes[byteIndex] >> ((bitPos + b) & 7)) & 1;
      v |= bit << b;
    }
    coeffs[i] = v & mask;
    bitPos += bits;
  }
}

function simpleBitPack(coeffs, bits) {
  // FIPS 204 SimpleBitPack: little-endian bit order.
  const totalBits = coeffs.length * bits;
  const out = Buffer.alloc(totalBits / 8);
  let bitPos = 0;
  for (let i = 0; i < coeffs.length; i++) {
    let v = coeffs[i];
    for (let b = 0; b < bits; b++) {
      if (v & 1) {
        out[(bitPos + b) >> 3] |= 1 << ((bitPos + b) & 7);
      }
      v >>= 1;
    }
    bitPos += bits;
  }
  return out;
}

function sampleInBall(ctilde) {
  const stream = shake256(ctilde, 256);
  let signBits = 0n;
  for (let i = 0; i < 8; i++) signBits |= BigInt(stream[i]) << BigInt(8 * i);
  const c = new Int32Array(N);
  let pos = 8;
  for (let i = N - TAU; i < N; i++) {
    let j;
    for (;;) {
      if (pos >= stream.length) throw new Error('sampleInBall exhausted');
      j = stream[pos++];
      if (j <= i) break;
    }
    c[i] = c[j];
    c[j] = (signBits & 1n) === 1n ? Q - 1 : 1;
    signBits >>= 1n;
  }
  return c;
}

function unpackPublicKey(pk) {
  if (pk.length !== PK_BYTES) return null;
  const rho = pk.subarray(0, 32);
  const t1 = new Array(K);
  let off = 32;
  for (let i = 0; i < K; i++) {
    const p = new Int32Array(N);
    bitUnpack(pk, off, p, 10);
    off += 320;
    t1[i] = p;
  }
  return { rho, t1 };
}

function unpackSignature(sig) {
  if (sig.length !== SIG_BYTES) return null;
  const ctilde = sig.subarray(0, CTILDE_BYTES);
  const z = new Array(L);
  let off = CTILDE_BYTES;
  const zBound = GAMMA1 - BETA;
  for (let i = 0; i < L; i++) {
    const p = new Int32Array(N);
    bitUnpack(sig, off, p, 20);
    for (let j = 0; j < N; j++) {
      const v = GAMMA1 - p[j];
      if (v <= -zBound || v >= zBound) return null;
      p[j] = v < 0 ? v + Q : v;
    }
    off += 640;
    z[i] = p;
  }
  // Hint decoding (FIPS 204 Algorithm 21) into per-polynomial bit vectors.
  const hints = new Array(K);
  for (let i = 0; i < K; i++) hints[i] = new Uint8Array(N);
  let idx = 0;
  for (let i = 0; i < K; i++) {
    const end = sig[off + OMEGA + i];
    if (end < idx || end > OMEGA) return null;
    for (let j = idx; j < end; j++) {
      if (j > idx && sig[off + j - 1] >= sig[off + j]) return null;
      hints[i][sig[off + j]] = 1;
    }
    idx = end;
  }
  return { ctilde, z, hints };
}

function decompose(a) {
  // Reference decomposition for gamma2 = (q-1)/32 (alpha = 523776, m = 16):
  // a = a1 * alpha + a0 with -alpha/2 < a0 <= alpha/2, returning a0 + q
  // and a1. Mirrors the reference implementation exactly.
  let a1 = (a + 127) >> 7;
  a1 = ((a1 * 1025 + (1 << 21)) >> 22) & 15;
  let a0plusQ = a - a1 * 523776;
  if (a0plusQ < (Q - 1) / 2) a0plusQ += Q;
  return { a0plusQ, a1 };
}

function useHint(hintPoly, wApprox) {
  const out = new Int32Array(N);
  for (let j = 0; j < N; j++) {
    const { a0plusQ, a1 } = decompose(wApprox[j]);
    if (hintPoly[j] === 0) {
      out[j] = a1;
    } else if (a0plusQ > Q) {
      out[j] = (a1 + 1) & 15;
    } else {
      out[j] = (a1 - 1) & 15;
    }
  }
  return out;
}

function w1Encode(w1) {
  const out = Buffer.alloc(K * 128);
  for (let i = 0; i < K; i++) {
    simpleBitPack(w1[i], 4).copy(out, i * 128);
  }
  return out;
}

export function mldsa65Verify(publicKey, message, signature) {
  try {
    if (!(publicKey instanceof Uint8Array) || !(signature instanceof Uint8Array)) return false;
    if (!(message instanceof Uint8Array)) return false;
    const pk = Buffer.from(publicKey.buffer, publicKey.byteOffset, publicKey.byteLength);
    const sig = Buffer.from(signature.buffer, signature.byteOffset, signature.byteLength);
    const msg = Buffer.from(message.buffer, message.byteOffset, message.byteLength);
    const unpacked = unpackPublicKey(pk);
    if (!unpacked) return false;
    const parsed = unpackSignature(sig);
    if (!parsed) return false;
    const { rho, t1 } = unpacked;
    const { ctilde, z, hints } = parsed;

    const tr = shake256(pk, 64);
    // Pure ML-DSA domain separation: M' = 0x00 || 0x00 || M (empty context).
    const muInput = Buffer.concat([tr, Buffer.from([0, 0]), msg]);
    const mu = shake256(muInput, 64);

    const A = expandA(rho);
    const c = sampleInBall(ctilde);
    const cHat = Int32Array.from(c);
    ntt(cHat);

    const zHat = new Array(L);
    for (let s = 0; s < L; s++) {
      zHat[s] = Int32Array.from(z[s]);
      ntt(zHat[s]);
    }

    const wApprox = new Array(K);
    for (let r = 0; r < K; r++) {
      const acc = new Int32Array(N);
      for (let s = 0; s < L; s++) {
        const a = A[r * L + s];
        const zh = zHat[s];
        for (let j = 0; j < N; j++) {
          acc[j] = (acc[j] + a[j] * zh[j]) % Q;
        }
      }
      // t1 * 2^d, then NTT.
      const t1Scaled = new Int32Array(N);
      for (let j = 0; j < N; j++) {
        t1Scaled[j] = mod(t1[r][j] * (1 << D));
      }
      ntt(t1Scaled);
      for (let j = 0; j < N; j++) {
        acc[j] = mod(acc[j] - (cHat[j] * t1Scaled[j]) % Q);
      }
      intt(acc);
      wApprox[r] = useHint(hints[r], acc);
    }
    const w1 = w1Encode(wApprox);
    const cInput = Buffer.concat([mu, w1]);
    const ctildePrime = shake256(cInput, CTILDE_BYTES);
    for (let i = 0; i < CTILDE_BYTES; i++) {
      if (ctildePrime[i] !== ctilde[i]) return false;
    }
    return true;
  } catch {
    return false;
  }
}

export const MLDSA65_PUBLIC_KEY_BYTES = PK_BYTES;
export const MLDSA65_SIGNATURE_BYTES = SIG_BYTES;

export function _selftest() {
  // 1. NTT roundtrip.
  const a = new Int32Array(N);
  let seed = 12345;
  for (let i = 0; i < N; i++) { seed = (seed * 1103515245 + 12345) & 0x7fffffff; a[i] = seed % Q; }
  const orig = Int32Array.from(a);
  ntt(a);
  intt(a);
  let okRound = true;
  for (let i = 0; i < N; i++) if (a[i] !== orig[i]) okRound = false;
  // 2. Multiplication via NTT vs schoolbook (negacyclic x^256+1).
  const b = new Int32Array(N);
  for (let i = 0; i < N; i++) { seed = (seed * 1103515245 + 12345) & 0x7fffffff; b[i] = seed % Q; }
  const prod = new Int32Array(N);
  for (let i = 0; i < N; i++) for (let j = 0; j < N; j++) {
    const k = i + j;
    if (k < N) prod[k] = (prod[k] + orig[i] * b[j]) % Q;
    else prod[k - N] = (prod[k - N] - orig[i] * b[j]) % Q;
  }
  for (let i = 0; i < N; i++) prod[i] = mod(prod[i]);
  const ah = Int32Array.from(orig); ntt(ah);
  const bh = Int32Array.from(b); ntt(bh);
  const ch = new Int32Array(N);
  for (let i = 0; i < N; i++) ch[i] = (ah[i] * bh[i]) % Q;
  intt(ch);
  let okMul = true;
  for (let i = 0; i < N; i++) if (ch[i] !== prod[i]) okMul = false;
  return { okRound, okMul };
}
