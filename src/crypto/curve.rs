//! Short-Weierstrass prime-order elliptic curves (`secp192r1` and `secp224k1`).

use super::uint::{Modulus, U256};

/// Validated affine curve point `(x, y)` in Montgomery coordinates.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct AffinePoint {
    x: U256,
    y: U256,
}

#[derive(Clone, Copy)]
struct JacobianPoint {
    x: U256,
    y: U256,
    z: U256,
    infinity: bool,
}

impl JacobianPoint {
    const INFINITY: Self = Self {
        x: U256::ZERO,
        y: U256::ZERO,
        z: U256::ZERO,
        infinity: true,
    };

    const fn from_affine(point: AffinePoint, one_mont: U256) -> Self {
        Self {
            x: point.x,
            y: point.y,
            z: one_mont,
            infinity: false,
        }
    }
}

/// Short-Weierstrass curve `y^2 = x^3 + ax + b (mod p)` with cofactor `h = 1`.
pub(crate) struct Curve {
    pub(crate) p: Modulus,
    pub(crate) n: Modulus,
    a_mont: U256,
    b_mont: U256,
    g: AffinePoint,
    one_mont: U256,
    scalar_bits: usize,
}

impl Curve {
    pub(crate) const fn new(
        p: U256,
        n: U256,
        a: U256,
        b: U256,
        gx: U256,
        gy: U256,
        scalar_bits: usize,
    ) -> Self {
        let p_mod = Modulus::new(p);
        let n_mod = Modulus::new(n);
        let a_mont = p_mod.encode_mont(a);
        let b_mont = p_mod.encode_mont(b);
        let g = AffinePoint {
            x: p_mod.encode_mont(gx),
            y: p_mod.encode_mont(gy),
        };
        let one_mont = p_mod.encode_mont(U256::ONE);
        Self {
            p: p_mod,
            n: n_mod,
            a_mont,
            b_mont,
            g,
            one_mont,
            scalar_bits,
        }
    }

    /// Validate `(x, y)` coordinates (`< p`, satisfies `y^2 = x^3 + ax + b (mod p)`).
    pub(crate) const fn validate_point(&self, x: U256, y: U256) -> Option<AffinePoint> {
        if x.ge(self.p.m) || y.ge(self.p.m) {
            return None;
        }
        let xm = self.p.encode_mont(x);
        let ym = self.p.encode_mont(y);
        let lhs = self.p.mont_mul(ym, ym);
        let x2 = self.p.mont_mul(xm, xm);
        let x3 = self.p.mont_mul(x2, xm);
        let ax = self.p.mont_mul(self.a_mont, xm);
        let rhs = self.p.add(self.p.add(x3, ax), self.b_mont);
        if !lhs.eq_const(rhs) {
            return None;
        }
        Some(AffinePoint { x: xm, y: ym })
    }

    fn point_double(&self, pt: JacobianPoint) -> JacobianPoint {
        if pt.infinity || pt.y.is_zero() {
            return JacobianPoint::INFINITY;
        }
        let xx = self.p.mont_mul(pt.x, pt.x);
        let yy = self.p.mont_mul(pt.y, pt.y);
        let yyyy = self.p.mont_mul(yy, yy);
        let zz = self.p.mont_mul(pt.z, pt.z);
        let zzzz = self.p.mont_mul(zz, zz);

        let x_yy = self.p.mont_mul(pt.x, yy);
        let two_x_yy = self.p.add(x_yy, x_yy);
        let s = self.p.add(two_x_yy, two_x_yy);

        let three_xx = self.p.add(self.p.add(xx, xx), xx);
        let a_zzzz = self.p.mont_mul(self.a_mont, zzzz);
        let m = self.p.add(three_xx, a_zzzz);

        let m2 = self.p.mont_mul(m, m);
        let two_s = self.p.add(s, s);
        let x3 = self.p.sub(m2, two_s);

        let two_yyyy = self.p.add(yyyy, yyyy);
        let four_yyyy = self.p.add(two_yyyy, two_yyyy);
        let eight_yyyy = self.p.add(four_yyyy, four_yyyy);
        let s_minus_x3 = self.p.sub(s, x3);
        let y3 = self.p.sub(self.p.mont_mul(m, s_minus_x3), eight_yyyy);

        let yz = self.p.mont_mul(pt.y, pt.z);
        let z3 = self.p.add(yz, yz);

        JacobianPoint {
            x: x3,
            y: y3,
            z: z3,
            infinity: false,
        }
    }

    fn point_add(&self, p1: JacobianPoint, p2: JacobianPoint) -> JacobianPoint {
        if p1.infinity {
            return p2;
        }
        if p2.infinity {
            return p1;
        }
        let z1z1 = self.p.mont_mul(p1.z, p1.z);
        let z2z2 = self.p.mont_mul(p2.z, p2.z);
        let u1 = self.p.mont_mul(p1.x, z2z2);
        let u2 = self.p.mont_mul(p2.x, z1z1);

        let z2z2z2 = self.p.mont_mul(p2.z, z2z2);
        let z1z1z1 = self.p.mont_mul(p1.z, z1z1);
        let s1 = self.p.mont_mul(p1.y, z2z2z2);
        let s2 = self.p.mont_mul(p2.y, z1z1z1);

        if u1 == u2 {
            return if s1 == s2 {
                self.point_double(p1)
            } else {
                JacobianPoint::INFINITY
            };
        }

        let h = self.p.sub(u2, u1);
        let r = self.p.sub(s2, s1);
        let hh = self.p.mont_mul(h, h);
        let hhh = self.p.mont_mul(h, hh);
        let v = self.p.mont_mul(u1, hh);

        let r2 = self.p.mont_mul(r, r);
        let two_v = self.p.add(v, v);
        let x3 = self.p.sub(self.p.sub(r2, hhh), two_v);

        let v_minus_x3 = self.p.sub(v, x3);
        let s1_hhh = self.p.mont_mul(s1, hhh);
        let y3 = self.p.sub(self.p.mont_mul(r, v_minus_x3), s1_hhh);

        let z1z2 = self.p.mont_mul(p1.z, p2.z);
        let z3 = self.p.mont_mul(z1z2, h);

        JacobianPoint {
            x: x3,
            y: y3,
            z: z3,
            infinity: false,
        }
    }

    fn lincomb(&self, u1: U256, u2: U256, pt: AffinePoint) -> Option<(U256, U256)> {
        let g_jac = JacobianPoint::from_affine(self.g, self.one_mont);
        let q_jac = JacobianPoint::from_affine(pt, self.one_mont);
        let g_plus_q = self.point_add(g_jac, q_jac);

        let mut acc = JacobianPoint::INFINITY;
        let mut bit = self.scalar_bits;
        while bit > 0 {
            bit -= 1;
            acc = self.point_double(acc);
            match (u1.bit(bit), u2.bit(bit)) {
                (true, true) => acc = self.point_add(acc, g_plus_q),
                (true, false) => acc = self.point_add(acc, g_jac),
                (false, true) => acc = self.point_add(acc, q_jac),
                (false, false) => {}
            }
        }

        if acc.infinity || acc.z.is_zero() {
            return None;
        }
        let z_inv = self.p.mont_inv(acc.z);
        let z_inv2 = self.p.mont_mul(z_inv, z_inv);
        let z_inv3 = self.p.mont_mul(z_inv2, z_inv);
        let x = self.p.decode_mont(self.p.mont_mul(acc.x, z_inv2));
        let y = self.p.decode_mont(self.p.mont_mul(acc.y, z_inv3));
        Some((x, y))
    }

    pub(crate) fn verify_digest(
        &self,
        pubkey: AffinePoint,
        digest: &[u8],
        r: U256,
        s: U256,
    ) -> bool {
        if r.is_zero() || r.ge(self.n.m) || s.is_zero() || s.ge(self.n.m) {
            return false;
        }
        let Some(mut z) = U256::from_be_slice(digest) else {
            return false;
        };
        if z.ge(self.n.m) {
            z = z.sub_no_borrow(self.n.m);
        }

        let s_inv = self.n.mod_inv(s);
        let u1 = self.n.mod_mul(z, s_inv);
        let u2 = self.n.mod_mul(r, s_inv);

        let Some((mut x, _)) = self.lincomb(u1, u2, pubkey) else {
            return false;
        };
        if x.ge(self.n.m) {
            x = x.sub_no_borrow(self.n.m);
        }
        x == r
    }

    /// SEC 1 v2 §4.1.6 ECDSA public-key candidate recovery for curves with `p = 3 (mod 4)` and `h = 1`.
    pub(crate) fn recover_candidates(
        &self,
        digest: &[u8],
        r: U256,
        s: U256,
    ) -> Option<([(U256, U256); 4], usize)> {
        debug_assert!((self.p.m.0[0] & 3) == 3);
        if r.is_zero() || r.ge(self.n.m) || s.is_zero() || s.ge(self.n.m) {
            return None;
        }
        let mut z = U256::from_be_slice(digest)?;
        if z.ge(self.n.m) {
            z = z.sub_no_borrow(self.n.m);
        }

        let r_inv = self.n.mod_inv(r);
        let neg_z = if z.is_zero() {
            U256::ZERO
        } else {
            self.n.m.sub_no_borrow(z)
        };
        let u1 = self.n.mod_mul(neg_z, r_inv);
        let u2 = self.n.mod_mul(s, r_inv);
        let sqrt_exp = self.p.m.add_no_overflow(U256::ONE).shr2();

        let mut out = [(U256::ZERO, U256::ZERO); 4];
        let mut count = 0usize;

        for x_r in [r, r.add_no_overflow(self.n.m)] {
            if x_r.ge(self.p.m) {
                continue;
            }
            let xm = self.p.encode_mont(x_r);
            let x2 = self.p.mont_mul(xm, xm);
            let x3 = self.p.mont_mul(x2, xm);
            let ax = self.p.mont_mul(self.a_mont, xm);
            let rhs = self.p.add(self.p.add(x3, ax), self.b_mont);

            let ym = self.p.mont_pow(rhs, sqrt_exp);
            if self.p.mont_mul(ym, ym) != rhs {
                continue;
            }
            let ym_neg = self.p.sub(U256::ZERO, ym);

            for y_cand in [ym, ym_neg] {
                let r_pt = AffinePoint { x: xm, y: y_cand };
                if let Some((qx, qy)) = self.lincomb(u1, u2, r_pt)
                    && let Some(q_pt) = self.validate_point(qx, qy)
                    && self.verify_digest(q_pt, digest, r, s)
                    && !out[..count].contains(&(qx, qy))
                {
                    out[count] = (qx, qy);
                    count += 1;
                }
            }
        }

        Some((out, count))
    }
}

/// SEC 2 `secp192r1` (`NIST P-192` / `prime192v1`) used by official PSN tickets.
pub(crate) const SECP192R1: Curve = Curve::new(
    U256::from_be_32([
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF,
    ]),
    U256::from_be_32([
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x99, 0xDE, 0xF8, 0x36, 0x14, 0x6B, 0xC9, 0xB1, 0xB4, 0xD2,
        0x28, 0x31,
    ]),
    U256::from_be_32([
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFC,
    ]),
    U256::from_be_32([
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x21, 0x05, 0x19, 0xE5, 0x9C, 0x80,
        0xE7, 0x0F, 0xA7, 0xE9, 0xAB, 0x72, 0x24, 0x30, 0x49, 0xFE, 0xB8, 0xDE, 0xEC, 0xC1, 0x46,
        0xB9, 0xB1,
    ]),
    U256::from_be_32([
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x8D, 0xA8, 0x0E, 0xB0, 0x30, 0x90,
        0xF6, 0x7C, 0xBF, 0x20, 0xEB, 0x43, 0xA1, 0x88, 0x00, 0xF4, 0xFF, 0x0A, 0xFD, 0x82, 0xFF,
        0x10, 0x12,
    ]),
    U256::from_be_32([
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x19, 0x2B, 0x95, 0xFF, 0xC8, 0xDA,
        0x78, 0x63, 0x10, 0x11, 0xED, 0x6B, 0x24, 0xCD, 0xD5, 0x73, 0xF9, 0x77, 0xA1, 0x1E, 0x79,
        0x48, 0x11,
    ]),
    192,
);

/// SEC 2 `secp224k1` used by official RPCN tickets (`n` is 225 bits).
pub(crate) const SECP224K1: Curve = Curve::new(
    U256::from_be_32([
        0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF,
        0xE5, 0x6D,
    ]),
    U256::from_be_32([
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0xDC, 0xE8, 0xD2, 0xEC, 0x61, 0x84, 0xCA, 0xF0, 0xA9, 0x71, 0x76, 0x9F,
        0xB1, 0xF7,
    ]),
    U256::ZERO,
    U256([5, 0, 0, 0]),
    U256::from_be_32([
        0x00, 0x00, 0x00, 0x00, 0xA1, 0x45, 0x5B, 0x33, 0x4D, 0xF0, 0x99, 0xDF, 0x30, 0xFC, 0x28,
        0xA1, 0x69, 0xA4, 0x67, 0xE9, 0xE4, 0x70, 0x75, 0xA9, 0x0F, 0x7E, 0x65, 0x0E, 0xB6, 0xB7,
        0xA4, 0x5C,
    ]),
    U256::from_be_32([
        0x00, 0x00, 0x00, 0x00, 0x7E, 0x08, 0x9F, 0xED, 0x7F, 0xBA, 0x34, 0x42, 0x82, 0xCA, 0xFB,
        0xD6, 0xF7, 0xE3, 0x19, 0xF7, 0xC0, 0xB0, 0xBD, 0x59, 0xE2, 0xCA, 0x4B, 0xDB, 0x55, 0x6D,
        0x61, 0xA5,
    ]),
    225,
);
