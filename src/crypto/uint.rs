//! 256-bit unsigned integer (`U256`) and CIOS Montgomery modular arithmetic.

/// 256-bit unsigned integer stored as 4 little-endian `u64` limbs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct U256(pub(crate) [u64; 4]);

impl U256 {
    pub(crate) const ZERO: Self = Self([0, 0, 0, 0]);
    pub(crate) const ONE: Self = Self([1, 0, 0, 0]);

    pub(crate) const fn is_zero(self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    pub(crate) const fn eq_const(self, rhs: Self) -> bool {
        self.0[0] == rhs.0[0]
            && self.0[1] == rhs.0[1]
            && self.0[2] == rhs.0[2]
            && self.0[3] == rhs.0[3]
    }

    pub(crate) const fn from_be_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > 32 {
            return None;
        }
        let mut padded = [0u8; 32];
        let offset = 32 - bytes.len();
        let mut i = 0;
        while i < bytes.len() {
            padded[offset + i] = bytes[i];
            i += 1;
        }
        Some(Self::from_be_32(padded))
    }

    pub(crate) const fn from_be_32(bytes: [u8; 32]) -> Self {
        let l3 = u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let l2 = u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let l1 = u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let l0 = u64::from_be_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        Self([l0, l1, l2, l3])
    }

    pub(crate) const fn to_be_32(self) -> [u8; 32] {
        let b3 = self.0[3].to_be_bytes();
        let b2 = self.0[2].to_be_bytes();
        let b1 = self.0[1].to_be_bytes();
        let b0 = self.0[0].to_be_bytes();
        [
            b3[0], b3[1], b3[2], b3[3], b3[4], b3[5], b3[6], b3[7], b2[0], b2[1], b2[2], b2[3],
            b2[4], b2[5], b2[6], b2[7], b1[0], b1[1], b1[2], b1[3], b1[4], b1[5], b1[6], b1[7],
            b0[0], b0[1], b0[2], b0[3], b0[4], b0[5], b0[6], b0[7],
        ]
    }

    pub(crate) const fn ge(self, rhs: Self) -> bool {
        let mut i = 4;
        while i > 0 {
            i -= 1;
            if self.0[i] > rhs.0[i] {
                return true;
            }
            if self.0[i] < rhs.0[i] {
                return false;
            }
        }
        true
    }

    pub(crate) const fn bit(self, index: usize) -> bool {
        let limb = index / 64;
        let bit = index % 64;
        if limb >= 4 {
            return false;
        }
        ((self.0[limb] >> bit) & 1) != 0
    }

    pub(crate) const fn add_no_overflow(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        let mut i = 0;
        while i < 4 {
            let sum = (self.0[i] as u128) + (rhs.0[i] as u128) + (carry as u128);
            out[i] = sum as u64;
            carry = (sum >> 64) as u64;
            i += 1;
        }
        assert!(carry == 0);
        Self(out)
    }

    pub(crate) const fn sub_no_borrow(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        let mut i = 0;
        while i < 4 {
            let lhs = self.0[i] as u128;
            let subtrahend = (rhs.0[i] as u128) + (borrow as u128);
            if lhs >= subtrahend {
                out[i] = (lhs - subtrahend) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + lhs - subtrahend) as u64;
                borrow = 1;
            }
            i += 1;
        }
        assert!(borrow == 0);
        Self(out)
    }

    pub(crate) const fn shl1_no_overflow(self) -> Self {
        assert!((self.0[3] >> 63) == 0);
        Self([
            self.0[0] << 1,
            (self.0[1] << 1) | (self.0[0] >> 63),
            (self.0[2] << 1) | (self.0[1] >> 63),
            (self.0[3] << 1) | (self.0[2] >> 63),
        ])
    }

    pub(crate) const fn shr2(self) -> Self {
        Self([
            (self.0[0] >> 2) | (self.0[1] << 62),
            (self.0[1] >> 2) | (self.0[2] << 62),
            (self.0[2] >> 2) | (self.0[3] << 62),
            self.0[3] >> 2,
        ])
    }
}

/// Odd modulus `< 2^254` with precomputed CIOS Montgomery constants (`R = 2^256`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Modulus {
    pub(crate) m: U256,
    neg_inv: u64,
    r2: U256,
}

impl Modulus {
    pub(crate) const fn new(m: U256) -> Self {
        assert!((m.0[0] & 1) == 1);
        assert!(m.0[3] < (1u64 << 62));

        let m0 = m.0[0];
        let mut inv = 1u64;
        let mut i = 0;
        while i < 6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
            i += 1;
        }
        assert!(m0.wrapping_mul(inv) == 1);
        let neg_inv = inv.wrapping_neg();
        assert!(m0.wrapping_mul(neg_inv) == u64::MAX);

        let mut r2 = U256::ONE;
        let mut bit = 0;
        while bit < 512 {
            let doubled = r2.shl1_no_overflow();
            r2 = if doubled.ge(m) {
                doubled.sub_no_borrow(m)
            } else {
                doubled
            };
            bit += 1;
        }

        Self { m, neg_inv, r2 }
    }

    #[inline]
    pub(crate) const fn add(&self, a: U256, b: U256) -> U256 {
        let sum = a.add_no_overflow(b);
        if sum.ge(self.m) {
            sum.sub_no_borrow(self.m)
        } else {
            sum
        }
    }

    #[inline]
    pub(crate) const fn sub(&self, a: U256, b: U256) -> U256 {
        if a.ge(b) {
            a.sub_no_borrow(b)
        } else {
            a.add_no_overflow(self.m).sub_no_borrow(b)
        }
    }

    #[inline]
    pub(crate) const fn encode_mont(&self, x: U256) -> U256 {
        self.mont_mul(x, self.r2)
    }

    #[inline]
    pub(crate) const fn decode_mont(&self, x: U256) -> U256 {
        self.mont_mul(x, U256::ONE)
    }

    /// CIOS Montgomery multiplication: `a * b * R^-1 mod m`.
    pub(crate) const fn mont_mul(&self, a: U256, b: U256) -> U256 {
        let mut t = [0u64; 5];
        let mut i = 0;
        while i < 4 {
            let ai = a.0[i] as u128;
            let mut carry = 0u128;
            let mut j = 0;
            while j < 4 {
                let prod = ai * (b.0[j] as u128) + (t[j] as u128) + carry;
                t[j] = prod as u64;
                carry = prod >> 64;
                j += 1;
            }
            let sum = (t[4] as u128) + carry;
            t[4] = sum as u64;

            let q = (t[0].wrapping_mul(self.neg_inv)) as u128;
            let prod0 = (t[0] as u128) + q * (self.m.0[0] as u128);
            let mut mcarry = prod0 >> 64;
            let mut k = 1;
            while k < 4 {
                let prod = q * (self.m.0[k] as u128) + (t[k] as u128) + mcarry;
                t[k - 1] = prod as u64;
                mcarry = prod >> 64;
                k += 1;
            }
            let msum = (t[4] as u128) + mcarry;
            t[3] = msum as u64;
            t[4] = (msum >> 64) as u64;
            i += 1;
        }
        assert!(t[4] == 0);
        let out = U256([t[0], t[1], t[2], t[3]]);
        if out.ge(self.m) {
            out.sub_no_borrow(self.m)
        } else {
            out
        }
    }

    /// Modular exponentiation `x_mont^exp` in Montgomery domain.
    pub(crate) fn mont_pow(&self, x_mont: U256, exp: U256) -> U256 {
        let mut acc = self.encode_mont(U256::ONE);
        let mut base = x_mont;
        for bit in 0..256 {
            if exp.bit(bit) {
                acc = self.mont_mul(acc, base);
            }
            base = self.mont_mul(base, base);
        }
        acc
    }

    /// Modular inverse `x^(m - 2) mod m` in Montgomery domain (`m` prime).
    pub(crate) fn mont_inv(&self, x_mont: U256) -> U256 {
        debug_assert!(!x_mont.is_zero());
        let exp = self.m.sub_no_borrow(U256([2, 0, 0, 0]));
        self.mont_pow(x_mont, exp)
    }

    pub(crate) fn mod_mul(&self, a: U256, b: U256) -> U256 {
        let am = self.encode_mont(a);
        let bm = self.encode_mont(b);
        self.decode_mont(self.mont_mul(am, bm))
    }

    pub(crate) fn mod_inv(&self, a: U256) -> U256 {
        let am = self.encode_mont(a);
        self.decode_mont(self.mont_inv(am))
    }
}
