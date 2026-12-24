// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust Ed25519 verification (RFC 8032) over Curve25519 using 5x51-bit
//! field limbs. Verification only; no signing and no secret handling.

use crate::sha512::sha512;

const MASK: u64 = (1u64 << 51) - 1;

type Fe = [u64; 5];

fn fe_zero() -> Fe {
    [0, 0, 0, 0, 0]
}

fn fe_one() -> Fe {
    [1, 0, 0, 0, 0]
}

fn fe_from_u64(v: u64) -> Fe {
    [v & MASK, v >> 51, 0, 0, 0]
}

fn fe_carry(mut t: [u128; 5]) -> Fe {
    for i in 0..4 {
        let c = t[i] >> 51;
        t[i] &= MASK as u128;
        t[i + 1] += c;
    }
    let c = t[4] >> 51;
    t[4] &= MASK as u128;
    t[0] += c * 19;
    let c0 = t[0] >> 51;
    t[0] &= MASK as u128;
    t[1] += c0;
    [
        t[0] as u64,
        t[1] as u64,
        t[2] as u64,
        t[3] as u64,
        t[4] as u64,
    ]
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    fe_carry([
        a[0] as u128 + b[0] as u128,
        a[1] as u128 + b[1] as u128,
        a[2] as u128 + b[2] as u128,
        a[3] as u128 + b[3] as u128,
        a[4] as u128 + b[4] as u128,
    ])
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let p2 = [
        2u128 * (MASK - 18) as u128,
        2u128 * MASK as u128,
        2u128 * MASK as u128,
        2u128 * MASK as u128,
        2u128 * MASK as u128,
    ];
    let mut t = [0u128; 5];
    for i in 0..5 {
        let v = a[i] as i128 - b[i] as i128 + p2[i] as i128;
        t[i] = v as u128;
    }
    fe_carry(t)
}

fn fe_neg(a: &Fe) -> Fe {
    fe_sub(&fe_zero(), a)
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let (a0, a1, a2, a3, a4) = (
        a[0] as u128,
        a[1] as u128,
        a[2] as u128,
        a[3] as u128,
        a[4] as u128,
    );
    let (b0, b1, b2, b3, b4) = (
        b[0] as u128,
        b[1] as u128,
        b[2] as u128,
        b[3] as u128,
        b[4] as u128,
    );
    let b1_19 = b1 * 19;
    let b2_19 = b2 * 19;
    let b3_19 = b3 * 19;
    let b4_19 = b4 * 19;
    let t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
    let t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
    let t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
    let t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;
    fe_carry([t0, t1, t2, t3, t4])
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_pow(base: &Fe, exp: &[u8; 32]) -> Fe {
    let mut r = fe_one();
    for i in (0..256).rev() {
        r = fe_sq(&r);
        if (exp[i / 8] >> (i % 8)) & 1 == 1 {
            r = fe_mul(&r, base);
        }
    }
    r
}

fn fe_inv(a: &Fe) -> Fe {
    // p - 2 = 2^255 - 21
    let mut exp = [0xffu8; 32];
    exp[0] = 0xeb;
    exp[31] = 0x7f;
    fe_pow(a, &exp)
}

fn fe_sqrt_m1() -> Fe {
    // 2^((p-1)/4) = 2^(2^253 - 5)
    let mut exp = [0xffu8; 32];
    exp[0] = 0xfb;
    exp[31] = 0x1f;
    fe_pow(&fe_from_u64(2), &exp)
}

fn fe_to_bytes(a: &Fe) -> [u8; 32] {
    let mut t = *a;
    for _ in 0..3 {
        for i in 0..4 {
            let c = t[i] >> 51;
            t[i] &= MASK;
            t[i + 1] += c;
        }
        let c = t[4] >> 51;
        t[4] &= MASK;
        t[0] += c * 19;
    }
    let p = [MASK - 18, MASK, MASK, MASK, MASK];
    let mut cand = [0u64; 5];
    let mut borrow: i128 = 0;
    for i in 0..5 {
        let mut v = t[i] as i128 - p[i] as i128 - borrow;
        if v < 0 {
            v += 1i128 << 51;
            borrow = 1;
        } else {
            borrow = 0;
        }
        cand[i] = v as u64;
    }
    if borrow == 0 {
        t = cand;
    }
    let mut out = [0u8; 32];
    for bit in 0..255 {
        if (t[bit / 51] >> (bit % 51)) & 1 == 1 {
            out[bit / 8] |= 1 << (bit % 8);
        }
    }
    out
}

fn fe_from_bytes(b: &[u8; 32]) -> Fe {
    let mut limbs = [0u64; 5];
    for bit in 0..255 {
        if (b[bit / 8] >> (bit % 8)) & 1 == 1 {
            limbs[bit / 51] |= 1u64 << (bit % 51);
        }
    }
    limbs
}

fn fe_is_odd(a: &Fe) -> bool {
    fe_to_bytes(a)[0] & 1 == 1
}

fn d_const() -> Fe {
    // d = -121665 / 121666 mod p, little-endian bytes.
    let bytes: [u8; 32] = [
        0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70,
        0x00, 0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c,
        0x03, 0x52,
    ];
    fe_from_bytes(&bytes)
}

#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

fn point_identity() -> Point {
    Point {
        x: fe_zero(),
        y: fe_one(),
        z: fe_one(),
        t: fe_zero(),
    }
}

fn point_add(p: &Point, q: &Point) -> Point {
    let a = fe_mul(&fe_sub(&p.y, &p.x), &fe_sub(&q.y, &q.x));
    let b = fe_mul(&fe_add(&p.y, &p.x), &fe_add(&q.y, &q.x));
    let tt = fe_mul(&p.t, &q.t);
    let c = fe_mul(&fe_add(&tt, &tt), &d_const());
    let zz = fe_mul(&p.z, &q.z);
    let d2 = fe_add(&zz, &zz);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d2, &c);
    let g = fe_add(&d2, &c);
    let h = fe_add(&b, &a);
    Point {
        x: fe_mul(&e, &f),
        y: fe_mul(&g, &h),
        t: fe_mul(&e, &h),
        z: fe_mul(&f, &g),
    }
}

fn point_double(p: &Point) -> Point {
    point_add(p, p)
}

fn point_compress(p: &Point) -> [u8; 32] {
    let zinv = fe_inv(&p.z);
    let x = fe_mul(&p.x, &zinv);
    let y = fe_mul(&p.y, &zinv);
    let mut out = fe_to_bytes(&y);
    if fe_is_odd(&x) {
        out[31] |= 0x80;
    }
    out
}

fn point_decompress(bytes: &[u8; 32]) -> Option<Point> {
    let sign = bytes[31] >> 7 == 1;
    let mut ybytes = *bytes;
    ybytes[31] &= 0x7f;
    let y = fe_from_bytes(&ybytes);
    let y2 = fe_sq(&y);
    let u = fe_sub(&y2, &fe_one());
    let v = fe_add(&fe_mul(&d_const(), &y2), &fe_one());
    let v_inv = fe_inv(&v);
    let a = fe_mul(&u, &v_inv);
    let mut exp = [0xffu8; 32];
    exp[0] = 0xfe;
    exp[31] = 0x0f;
    let mut x = fe_pow(&a, &exp);
    if fe_sq(&x) != a {
        x = fe_mul(&x, &fe_sqrt_m1());
        if fe_sq(&x) != a {
            return None;
        }
    }
    if x == fe_zero() && sign {
        return None;
    }
    if fe_is_odd(&x) != sign {
        x = fe_neg(&x);
    }
    let t = fe_mul(&x, &y);
    Some(Point {
        x,
        y,
        z: fe_one(),
        t,
    })
}

fn base_point() -> Option<Point> {
    let mut b = [0x66u8; 32];
    b[0] = 0x58;
    point_decompress(&b)
}

fn scalar_mult(scalar: &[u8; 32], point: &Point) -> Point {
    let mut r = point_identity();
    let mut p = *point;
    for i in 0..256 {
        if (scalar[i / 8] >> (i % 8)) & 1 == 1 {
            r = point_add(&r, &p);
        }
        p = point_double(&p);
    }
    r
}

const L: [u64; 4] = [
    0x5812631a5cf5d3ed,
    0x14def9dea2f79cd6,
    0x0000000000000000,
    0x1000000000000000,
];

fn scalar_from_bytes(s: &[u8]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for i in 0..4 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&s[i * 8..i * 8 + 8]);
        out[i] = u64::from_le_bytes(b);
    }
    out
}

fn scalar_lt_l(s: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if s[i] < L[i] {
            return true;
        }
        if s[i] > L[i] {
            return false;
        }
    }
    false
}

fn scalar_sub_l(s: &mut [u64; 4]) {
    let mut borrow: u128 = 0;
    for i in 0..4 {
        let a = s[i] as u128;
        let b = L[i] as u128 + borrow;
        if a >= b {
            s[i] = (a - b) as u64;
            borrow = 0;
        } else {
            s[i] = ((1u128 << 64) + a - b) as u64;
            borrow = 1;
        }
    }
}

fn scalar_reduce(input: &[u8; 64]) -> [u8; 32] {
    let mut r = [0u64; 4];
    for byte_idx in (0..64).rev() {
        let byte = input[byte_idx];
        for bit in (0..8).rev() {
            let mut carry = ((byte >> bit) & 1) as u64;
            for limb in &mut r {
                let next = *limb >> 63;
                *limb = (*limb << 1) | carry;
                carry = next;
            }
            if !scalar_lt_l(&r) {
                scalar_sub_l(&mut r);
            }
        }
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&r[i].to_le_bytes());
    }
    out
}

/// Verifies an Ed25519 signature over `message` with a 32-byte public key.
pub fn verify(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let s = scalar_from_bytes(&signature[32..64]);
    if !scalar_lt_l(&s) {
        return false;
    }
    let a = match point_decompress(public) {
        Some(p) => p,
        None => return false,
    };
    let mut rbytes = [0u8; 32];
    rbytes.copy_from_slice(&signature[0..32]);
    let r = match point_decompress(&rbytes) {
        Some(p) => p,
        None => return false,
    };
    let base = match base_point() {
        Some(p) => p,
        None => return false,
    };
    let mut h = Vec::with_capacity(64 + message.len());
    h.extend_from_slice(&rbytes);
    h.extend_from_slice(public);
    h.extend_from_slice(message);
    let k = scalar_reduce(&sha512(&h));
    let s_bytes: [u8; 32] = signature[32..64].try_into().unwrap_or([0u8; 32]);
    let sb = scalar_mult(&s_bytes, &base);
    let ka = scalar_mult(&k, &a);
    let rhs = point_add(&r, &ka);
    point_compress(&sb) == point_compress(&rhs)
}
