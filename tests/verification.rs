use core::time::Duration;
use psn_codec::{
    AccountId, BirthDate, Error, InvalidKey, Key, Realm, RecoverError, ServiceId, TimeError,
    UserId, VERSION_20, VERSION_21, VERSION_30, Verifier,
};
use std::collections::BTreeMap;

const PSN20: &[u8] = include_bytes!("fixtures/psn20-synthetic.bin");
const PSN21: &[u8] = include_bytes!("fixtures/psn21-synthetic.bin");
const PSN30: &[u8] = include_bytes!("fixtures/psn30-synthetic.bin");
const RPCN_SIGNED: &[u8] = include_bytes!("fixtures/rpcn21-signed.bin");
const RPCN_UNSIGNED: &[u8] = include_bytes!("fixtures/rpcn21-unsigned.bin");

const SYNTHETIC_PSN_MARKER: [u8; 4] = [0x11, 0x22, 0x33, 0x44];
const SYNTHETIC_PSN_X_HEX: &str = "000fe92268208b108c762ddb4c67ebac11e8238eaec230ff";
const SYNTHETIC_PSN_Y_HEX: &str = "4416336a25ac2cd27eeaedef4affbe0d86cef4981abb7089";

const SYNTHETIC_RPCN_X: [u8; 28] = [
    0x0e, 0x70, 0x7e, 0x96, 0xe8, 0xc1, 0x72, 0x4d, 0xfd, 0x34, 0xb2, 0xdc, 0x9d, 0x55, 0xdb, 0x33,
    0x09, 0x5e, 0xba, 0xc3, 0x58, 0x6b, 0xa5, 0x5c, 0x94, 0x3d, 0xa8, 0x20,
];
const SYNTHETIC_RPCN_Y: [u8; 28] = [
    0x40, 0xae, 0x87, 0xfd, 0x51, 0x72, 0x4e, 0x46, 0x43, 0x62, 0x5b, 0xc7, 0x70, 0x4c, 0x43, 0xdc,
    0xb2, 0xc2, 0xfb, 0xb2, 0x71, 0x3a, 0xf6, 0x6d, 0xfb, 0x06, 0x43, 0x18,
];

const DUAL_KEYS: [Key; 3] = [
    Key::rpcn(),
    match Key::new(&SYNTHETIC_RPCN_X, &SYNTHETIC_RPCN_Y) {
        Ok(k) => k,
        Err(_) => panic!(),
    },
    match Key::psn(SYNTHETIC_PSN_X_HEX, SYNTHETIC_PSN_Y_HEX) {
        Ok(k) => k,
        Err(_) => panic!(),
    },
];

const RPCN_TEST_KEYS: [Key; 1] = [match Key::new(&SYNTHETIC_RPCN_X, &SYNTHETIC_RPCN_Y) {
    Ok(k) => k,
    Err(_) => panic!(),
}];

const DUAL_VERIFIER: Verifier<'static> = Verifier::new(&DUAL_KEYS);

mod test_signer {
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Big([u64; 4]);

    impl Big {
        const ZERO: Self = Self([0; 4]);

        fn from_be(bytes: &[u8]) -> Self {
            let mut buf = [0u8; 32];
            buf[32 - bytes.len()..].copy_from_slice(bytes);
            let mut out = [0u64; 4];
            for (i, slot) in out.iter_mut().enumerate() {
                let off = (3 - i) * 8;
                *slot = u64::from_be_bytes(buf[off..off + 8].try_into().unwrap());
            }
            Self(out)
        }

        fn to_be_trimmed(self) -> Vec<u8> {
            let mut buf = [0u8; 32];
            for i in 0..4 {
                let off = (3 - i) * 8;
                buf[off..off + 8].copy_from_slice(&self.0[i].to_be_bytes());
            }
            let first = buf.iter().position(|&b| b != 0).unwrap_or(31);
            buf[first..].to_vec()
        }

        fn is_zero(self) -> bool {
            self.0.iter().all(|&w| w == 0)
        }

        fn ge(self, rhs: Self) -> bool {
            for i in (0..4).rev() {
                if self.0[i] != rhs.0[i] {
                    return self.0[i] > rhs.0[i];
                }
            }
            true
        }

        fn bit(self, idx: usize) -> bool {
            ((self.0[idx / 64] >> (idx % 64)) & 1) != 0
        }

        fn shl1(self) -> Self {
            Self([
                self.0[0] << 1,
                (self.0[1] << 1) | (self.0[0] >> 63),
                (self.0[2] << 1) | (self.0[1] >> 63),
                (self.0[3] << 1) | (self.0[2] >> 63),
            ])
        }

        fn add(self, rhs: Self) -> Self {
            let mut out = [0u64; 4];
            let mut c = 0u128;
            for (slot, (&a, &b)) in out.iter_mut().zip(self.0.iter().zip(&rhs.0)) {
                let s = (a as u128) + (b as u128) + c;
                *slot = s as u64;
                c = s >> 64;
            }
            Self(out)
        }

        fn sub(self, rhs: Self) -> Self {
            let mut out = [0u64; 4];
            let mut b = 0u128;
            for (slot, (&lhs_w, &rhs_w)) in out.iter_mut().zip(self.0.iter().zip(&rhs.0)) {
                let lhs = lhs_w as u128;
                let sub = (rhs_w as u128) + b;
                if lhs >= sub {
                    *slot = (lhs - sub) as u64;
                    b = 0;
                } else {
                    *slot = ((1u128 << 64) + lhs - sub) as u64;
                    b = 1;
                }
            }
            Self(out)
        }

        fn mod_add(self, rhs: Self, m: Self) -> Self {
            let s = self.add(rhs);
            if s.ge(m) { s.sub(m) } else { s }
        }

        fn mod_mul(self, rhs: Self, m: Self) -> Self {
            let mut res = Self::ZERO;
            let mut base = if self.ge(m) { self.sub(m) } else { self };
            for bit in 0..256 {
                if rhs.bit(bit) {
                    res = res.mod_add(base, m);
                }
                base = base.shl1();
                if base.ge(m) {
                    base = base.sub(m);
                }
            }
            res
        }
    }

    fn sha1(data: &[u8]) -> [u8; 20] {
        let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
        let mut msg = data.to_vec();
        let bits = (data.len() as u64) * 8;
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bits.to_be_bytes());
        for chunk in msg.as_chunks::<64>().0 {
            let mut w = [0u32; 80];
            for (slot, wb) in w.iter_mut().take(16).zip(chunk.as_chunks::<4>().0) {
                *slot = u32::from_be_bytes(*wb);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                    20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                    _ => (b ^ c ^ d, 0xCA62C1D6),
                };
                let t = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = t;
            }
            for (s, v) in h.iter_mut().zip([a, b, c, d, e]) {
                *s = s.wrapping_add(v);
            }
        }
        let mut out = [0u8; 20];
        for (i, w) in h.into_iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn sha224(data: &[u8]) -> [u8; 28] {
        const K: [u32; 64] = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
            0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
            0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
            0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
            0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
            0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
            0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
            0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
            0xc67178f2,
        ];
        let mut h: [u32; 8] = [
            0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7,
            0xbefa4fa4,
        ];
        let mut msg = data.to_vec();
        let bits = (data.len() as u64) * 8;
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bits.to_be_bytes());
        for chunk in msg.as_chunks::<64>().0 {
            let mut w = [0u32; 64];
            for (slot, wb) in w.iter_mut().take(16).zip(chunk.as_chunks::<4>().0) {
                *slot = u32::from_be_bytes(*wb);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(s0.wrapping_add(maj));
            }
            for (s, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
                *s = s.wrapping_add(v);
            }
        }
        let mut out = [0u8; 28];
        for i in 0..7 {
            out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
        }
        out
    }

    fn encode_der(r: &[u8], s: &[u8]) -> Vec<u8> {
        fn enc_int(v: &[u8]) -> Vec<u8> {
            let mut out = vec![0x02];
            if (v[0] & 0x80) != 0 {
                out.push((v.len() + 1) as u8);
                out.push(0);
            } else {
                out.push(v.len() as u8);
            }
            out.extend_from_slice(v);
            out
        }
        let mut body = enc_int(r);
        body.extend_from_slice(&enc_int(s));
        let mut out = vec![0x30, body.len() as u8];
        out.extend_from_slice(&body);
        out
    }

    const D_PSN: [u8; 24] = [
        0x66, 0xa3, 0xc5, 0x2e, 0x0c, 0xca, 0xe1, 0x1d, 0x8f, 0xa4, 0xbf, 0x74, 0xbc, 0xd4, 0xf0,
        0x9c, 0x9a, 0x05, 0x92, 0xdd, 0xfd, 0x92, 0x6f, 0x41,
    ];
    const R_PSN: [u8; 24] = [
        0x10, 0x2c, 0x71, 0x09, 0x51, 0xdf, 0x80, 0xb1, 0xa2, 0x95, 0xd5, 0x19, 0x7d, 0x77, 0x12,
        0xa2, 0xc7, 0x35, 0xcc, 0xf3, 0x21, 0x29, 0x4e, 0xdb,
    ];
    const KINV_PSN: [u8; 24] = [
        0x0f, 0x4d, 0x74, 0x7f, 0x49, 0x24, 0x8c, 0x5e, 0x48, 0x04, 0x2c, 0xd6, 0x69, 0x0b, 0x56,
        0x65, 0x71, 0x61, 0x21, 0xf1, 0x0c, 0x12, 0xb3, 0x9c,
    ];
    /// Generator `G_x` on `secp192r1` (`k = 1`, `k^-1 = 1`).
    pub const G_X_PSN: [u8; 24] = [
        0x18, 0x8d, 0xa8, 0x0e, 0xb0, 0x30, 0x90, 0xf6, 0x7c, 0xbf, 0x20, 0xeb, 0x43, 0xa1, 0x88,
        0x00, 0xf4, 0xff, 0x0a, 0xfd, 0x82, 0xff, 0x10, 0x12,
    ];
    pub const ONE_PSN: [u8; 24] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ];

    const D_RPCN: [u8; 28] = [
        0xdf, 0x3e, 0xee, 0x39, 0x86, 0x6b, 0x1d, 0xd8, 0x43, 0x3d, 0x63, 0x0a, 0x60, 0xd8, 0x9e,
        0x9d, 0xa2, 0xa4, 0x9a, 0xe3, 0x91, 0x45, 0xd6, 0x5b, 0x15, 0x89, 0xea, 0x1f,
    ];
    const R_RPCN: [u8; 29] = [
        0x00, 0x9b, 0x69, 0xa6, 0x42, 0x06, 0xcc, 0x67, 0x57, 0x21, 0x3a, 0xba, 0x51, 0xfa, 0x40,
        0x27, 0x4b, 0xd5, 0x12, 0x7a, 0x3b, 0x9e, 0x42, 0x85, 0xbf, 0x7b, 0x83, 0xd8, 0x1e,
    ];
    const KINV_RPCN: [u8; 29] = [
        0x00, 0x2d, 0xc8, 0x3c, 0xb2, 0x06, 0x29, 0x63, 0x53, 0x18, 0x10, 0x4b, 0xb5, 0x80, 0xe3,
        0xf5, 0x29, 0xdf, 0xb4, 0xff, 0x3a, 0x3a, 0x68, 0xc5, 0xf1, 0xa4, 0xee, 0x03, 0x7b,
    ];

    pub fn sign_psn_ticket(
        body_section: &[u8],
        marker: [u8; 4],
        pad_zeros: Option<usize>,
    ) -> Vec<u8> {
        sign_psn_ticket_with(
            &D_PSN,
            &R_PSN,
            &KINV_PSN,
            body_section,
            marker,
            pad_zeros,
            false,
        )
    }

    pub fn sign_psn_ticket_alt_nonce(body_section: &[u8], marker: [u8; 4]) -> Vec<u8> {
        sign_psn_ticket_with(
            &D_PSN,
            &G_X_PSN,
            &ONE_PSN,
            body_section,
            marker,
            None,
            false,
        )
    }

    pub fn sign_psn_ticket_negated_s(body_section: &[u8], marker: [u8; 4]) -> Vec<u8> {
        sign_psn_ticket_with(&D_PSN, &R_PSN, &KINV_PSN, body_section, marker, None, true)
    }

    pub fn sign_psn_ticket_with(
        d_bytes: &[u8; 24],
        r_bytes: &[u8; 24],
        kinv_bytes: &[u8; 24],
        body_section: &[u8],
        marker: [u8; 4],
        pad_zeros: Option<usize>,
        negate_s: bool,
    ) -> Vec<u8> {
        let n = Big::from_be(&[
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x99, 0xDE,
            0xF8, 0x36, 0x14, 0x6B, 0xC9, 0xB1, 0xB4, 0xD2, 0x28, 0x31,
        ]);
        let d = Big::from_be(d_bytes);
        let r = Big::from_be(r_bytes);
        let kinv = Big::from_be(kinv_bytes);
        let rd = r.mod_mul(d, n);

        let slots = if pad_zeros.is_some() {
            52usize..=62
        } else {
            56usize..=62
        };
        for slot_len in slots {
            let footer_len = (8 + 4 + slot_len) as u16;
            let declared = (body_section.len() + 4 + usize::from(footer_len)) as u32;
            let mut prefix = Vec::new();
            prefix.extend_from_slice(&super::VERSION_21.to_be_bytes());
            prefix.extend_from_slice(&declared.to_be_bytes());
            prefix.extend_from_slice(body_section);
            prefix.extend_from_slice(&0x3002u16.to_be_bytes());
            prefix.extend_from_slice(&footer_len.to_be_bytes());
            prefix.extend_from_slice(&[0x00, 0x08, 0x00, 0x04]);
            prefix.extend_from_slice(&marker);
            prefix.extend_from_slice(&[0x00, 0x08]);
            prefix.extend_from_slice(&(slot_len as u16).to_be_bytes());

            let z = Big::from_be(&sha1(&prefix));
            let mut s = kinv.mod_mul(z.mod_add(rd, n), n);
            if s.is_zero() {
                continue;
            }
            if negate_s {
                s = n.sub(s);
            }
            let der = encode_der(&r.to_be_trimmed(), &s.to_be_trimmed());
            if der.len() <= slot_len {
                let actual_pad = slot_len - der.len();
                if pad_zeros.is_none_or(|want| want == actual_pad) {
                    prefix.extend_from_slice(&der);
                    prefix.resize(prefix.len() + actual_pad, 0);
                    return prefix;
                }
            }
        }
        panic!("failed to sign PSN test vector");
    }

    pub fn sign_rpcn_ticket(body_section: &[u8], trailing_zeros: usize) -> Vec<u8> {
        let n = Big::from_be(&[
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0xDC, 0xE8, 0xD2, 0xEC, 0x61, 0x84, 0xCA, 0xF0, 0xA9, 0x71, 0x76, 0x9F, 0xB1,
            0xF7,
        ]);
        let d = Big::from_be(&D_RPCN);
        let r = Big::from_be(&R_RPCN);
        let kinv = Big::from_be(&KINV_RPCN);
        let z = Big::from_be(&sha224(body_section));
        let s = kinv.mod_mul(z.mod_add(r.mod_mul(d, n), n), n);
        let mut sig = encode_der(&r.to_be_trimmed(), &s.to_be_trimmed());
        sig.resize(sig.len() + trailing_zeros, 0);

        let footer_len = (8 + 4 + sig.len()) as u16;
        let declared = (body_section.len() + 4 + usize::from(footer_len)) as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&super::VERSION_21.to_be_bytes());
        out.extend_from_slice(&declared.to_be_bytes());
        out.extend_from_slice(body_section);
        out.extend_from_slice(&0x3002u16.to_be_bytes());
        out.extend_from_slice(&footer_len.to_be_bytes());
        out.extend_from_slice(&[0x00, 0x08, 0x00, 0x04]);
        out.extend_from_slice(b"RPCN");
        out.extend_from_slice(&[0x00, 0x08]);
        out.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        out.extend_from_slice(&sig);
        out
    }

    pub fn build_body_21(
        issuer_id: u32,
        issued_ms: u64,
        expires_ms: u64,
        account_id: u64,
        online_id: &str,
        service_id: &str,
        tail_ext: Option<(u16, &[u8])>,
    ) -> Vec<u8> {
        fn push_tlv(dst: &mut Vec<u8>, tag: u16, payload: &[u8]) {
            dst.extend_from_slice(&tag.to_be_bytes());
            dst.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            dst.extend_from_slice(payload);
        }
        let mut fields = Vec::new();
        push_tlv(&mut fields, 8, b"synthetic-test-ser!!");
        push_tlv(&mut fields, 1, &issuer_id.to_be_bytes());
        push_tlv(&mut fields, 7, &issued_ms.to_be_bytes());
        push_tlv(&mut fields, 7, &expires_ms.to_be_bytes());
        push_tlv(&mut fields, 2, &account_id.to_be_bytes());
        let mut name = [0u8; 32];
        name[..online_id.len()].copy_from_slice(online_id.as_bytes());
        push_tlv(&mut fields, 4, &name);
        push_tlv(&mut fields, 8, b"us\0\0");
        push_tlv(&mut fields, 4, b"c9\0\0");
        let mut svc = [0u8; 24];
        svc[..service_id.len()].copy_from_slice(service_id.as_bytes());
        push_tlv(&mut fields, 8, &svc);
        push_tlv(&mut fields, 1, &0x0000_0100u32.to_be_bytes());

        match tail_ext {
            Some((0x0008, cookie)) => {
                push_tlv(&mut fields, 8, cookie);
                push_tlv(&mut fields, 0, &[]);
                push_tlv(&mut fields, 0, &[]);
            }
            Some((tag, ext)) => {
                push_tlv(&mut fields, tag, ext);
                push_tlv(&mut fields, 0, &[]);
            }
            None => {
                push_tlv(&mut fields, 0, &[]);
                push_tlv(&mut fields, 0, &[]);
            }
        }

        let mut body = Vec::new();
        push_tlv(&mut body, 0x3000, &fields);
        body
    }
}

#[test]
fn real_known_public_keys_validate_and_bad_keys_reject() {
    let _official = Key::rpcn();

    let lbp = Key::psn(
        "39c62d061d4ee35c5f3f7531de0af3cf918346526edac727",
        "a5d578b55113e612bf1878d4cc939d61a41318403b5bdf86",
    )
    .unwrap();
    let lbp_upper = Key::psn(
        "39C62D061D4EE35C5F3F7531DE0AF3CF918346526EDAC727",
        "A5D578B55113E612BF1878D4CC939D61A41318403B5BDF86",
    )
    .unwrap();
    assert_eq!(lbp, lbp_upper);

    let skate3 = Key::psn(
        "0a93f2d73da8fe51c59872fad192b832f8b9dabde8587233",
        "93131936a54a0ea51117f74518e56aae95f6baff4b29f999",
    )
    .unwrap();
    assert_ne!(lbp, skate3);

    // Multi-key ring accepts PSN21 even when unrelated PSN and RPCN keys precede the matching key.
    let multi = [
        Key::rpcn(),
        lbp,
        skate3,
        Key::psn(SYNTHETIC_PSN_X_HEX, SYNTHETIC_PSN_Y_HEX).unwrap(),
    ];
    let v = Verifier::new(&multi);
    assert!(v.verify_at(PSN21, Duration::from_millis(1_500)).is_ok());

    assert_eq!(Key::psn(&"0".repeat(48), &"0".repeat(48)), Err(InvalidKey));
    assert_eq!(Key::psn(&"f".repeat(48), &"f".repeat(48)), Err(InvalidKey));
    assert_eq!(Key::psn("", SYNTHETIC_PSN_Y_HEX), Err(InvalidKey));
    assert_eq!(
        Key::psn(&SYNTHETIC_PSN_X_HEX[..47], SYNTHETIC_PSN_Y_HEX),
        Err(InvalidKey)
    );
    assert_eq!(
        Key::psn(&format!("{SYNTHETIC_PSN_X_HEX}00"), SYNTHETIC_PSN_Y_HEX),
        Err(InvalidKey)
    );
    assert_eq!(
        Key::psn(
            &format!("0x{}", &SYNTHETIC_PSN_X_HEX[..46]),
            SYNTHETIC_PSN_Y_HEX
        ),
        Err(InvalidKey)
    );
    assert_eq!(
        Key::psn(
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            SYNTHETIC_PSN_Y_HEX
        ),
        Err(InvalidKey)
    );
    assert_eq!(Key::new(&[], &[1]), Err(InvalidKey));
    assert_eq!(Key::new(&[1], &[]), Err(InvalidKey));
    assert_eq!(Key::new(&[0; 33], &[0; 33]), Err(InvalidKey));
    // Off-curve custom key constructs as coordinates, and Verifier safely ignores it during curve validation.
    let off_curve = [Key::new(&[0; 28], &[0; 28]).unwrap()];
    assert_eq!(
        Verifier::new(&off_curve).verify_at(RPCN_SIGNED, Duration::from_millis(1_500)),
        Err(Error::RealmNotAllowed { realm: Realm::Rpcn })
    );
}

#[test]
fn all_signed_fixtures_verify_and_populate_complete_user_attributes() {
    let now = Duration::from_millis(1_500);

    for (raw, expected_ver) in [
        (PSN20, VERSION_20),
        (PSN21, VERSION_21),
        (PSN30, VERSION_30),
    ] {
        let user = DUAL_VERIFIER.verify_at(raw, now).unwrap();
        assert_eq!(user.realm(), Realm::Psn);
        assert_eq!(user.version(), expected_ver);
        assert_eq!(user.key_marker(), SYNTHETIC_PSN_MARKER);
        assert_eq!(user.serial(), b"official-layout-test");
        assert_eq!(user.issuer_id(), 0x100);
        assert_eq!(user.issued(), Duration::from_millis(1_000));
        assert_eq!(user.expires(), Duration::from_millis(2_000));
        assert_eq!(u64::from(user.account_id()), 123_456);
        assert_eq!(user.online_id().as_str(), "Synthetic_User");
        assert_eq!(user.region(), *b"fr\0\x02");
        assert_eq!(user.domain(), "c9");
        assert_eq!(user.service_id().as_str().unwrap(), "TEST-PSN-SERVICE");
        assert_eq!(user.status(), 0x1800_0200);
        assert_eq!(user.cookie(), None);
        assert_eq!(user.entitlements(), None);
        if expected_ver == VERSION_30 {
            assert_eq!(
                user.date_of_birth(),
                Some(BirthDate {
                    year: 2000,
                    month: 2,
                    day: 29
                })
            );
        } else {
            assert_eq!(user.date_of_birth(), None);
        }
    }

    let rpcn = DUAL_VERIFIER.verify_at(RPCN_SIGNED, now).unwrap();
    assert_eq!(rpcn.realm(), Realm::Rpcn);
    assert_eq!(rpcn.version(), VERSION_21);
    assert_eq!(rpcn.key_marker(), *b"RPCN");
    assert_eq!(u64::from(rpcn.account_id()), 0x0102_0304_0506_0708);
    assert_eq!(rpcn.online_id().as_str(), "Test_Player");
    assert_eq!(rpcn.domain(), "un");
    assert_eq!(rpcn.service_id().as_str().unwrap(), "TEST-SERVICE");
    assert_eq!(rpcn.issued(), Duration::from_millis(1_000));
    assert_eq!(rpcn.expires(), Duration::from_millis(2_000));
    assert_eq!(rpcn.cookie(), None);
    assert_eq!(rpcn.entitlements(), None);
}

#[test]
fn colliding_account_id_and_online_id_across_psn_and_rpcn_stay_distinct_by_user_id() {
    let shared_body = test_signer::build_body_21(
        0x100,
        1_000,
        2_000,
        42,
        "Same_Player",
        "UP0001-BLUS30001_00",
        None,
    );
    let psn_raw = test_signer::sign_psn_ticket(&shared_body, SYNTHETIC_PSN_MARKER, None);
    let rpcn_raw = test_signer::sign_rpcn_ticket(&shared_body, 0);

    let now = Duration::from_millis(1_500);
    let psn_user = DUAL_VERIFIER.verify_at(&psn_raw, now).unwrap();
    let rpcn_user = DUAL_VERIFIER.verify_at(&rpcn_raw, now).unwrap();

    assert_eq!(psn_user.account_id(), rpcn_user.account_id());
    assert_eq!(psn_user.online_id(), rpcn_user.online_id());
    assert_ne!(psn_user.id(), rpcn_user.id());
    assert_eq!(
        psn_user.id(),
        UserId {
            realm: Realm::Psn,
            account_id: AccountId::from(42)
        }
    );
    assert_eq!(
        rpcn_user.id(),
        UserId {
            realm: Realm::Rpcn,
            account_id: AccountId::from(42)
        }
    );

    let mut store = BTreeMap::new();
    store.insert(psn_user.id(), "psn-save");
    store.insert(rpcn_user.id(), "rpcn-save");
    assert_eq!(store.len(), 2);
}

#[test]
fn rpcn_cookie_and_psn21_entitlement_extensions_are_verified_and_retained() {
    let now = Duration::from_millis(1_500);

    let cookie_body = test_signer::build_body_21(
        0x100,
        1_000,
        2_000,
        99,
        "Cookie_User",
        "TEST-SERVICE",
        Some((0x0008, &[0xde, 0xad, 0xbe, 0xef])),
    );
    let rpcn_cookie = test_signer::sign_rpcn_ticket(&cookie_body, 0);
    let user = DUAL_VERIFIER.verify_at(&rpcn_cookie, now).unwrap();
    assert_eq!(user.cookie(), Some(&[0xde, 0xad, 0xbe, 0xef][..]));
    assert_eq!(user.entitlements(), None);

    let ent_body = test_signer::build_body_21(
        0x100,
        1_000,
        2_000,
        100,
        "DLC_Owner",
        "TEST-PSN-SERVICE",
        Some((0x3001, &[0x01, 0x02, 0x03, 0x04, 0x05])),
    );
    let psn_ent = test_signer::sign_psn_ticket(&ent_body, SYNTHETIC_PSN_MARKER, None);
    let user = DUAL_VERIFIER.verify_at(&psn_ent, now).unwrap();
    assert_eq!(
        user.entitlements(),
        Some(&[0x01, 0x02, 0x03, 0x04, 0x05][..])
    );
    assert_eq!(user.cookie(), None);
}

#[test]
fn der_trailing_padding_rules_for_psn_and_rpcn() {
    let now = Duration::from_millis(1_500);
    let body = test_signer::build_body_21(0x100, 1_000, 2_000, 7, "Pad_Tester", "SVC-1", None);

    for pad in [0usize, 1, 2] {
        let raw = test_signer::sign_psn_ticket(&body, SYNTHETIC_PSN_MARKER, Some(pad));
        assert!(DUAL_VERIFIER.verify_at(&raw, now).is_ok(), "PSN pad {pad}");
    }
    let pad3 = test_signer::sign_psn_ticket(&body, SYNTHETIC_PSN_MARKER, Some(3));
    assert_eq!(
        DUAL_VERIFIER.verify_at(&pad3, now),
        Err(Error::InvalidSignature {
            realm: Realm::Psn,
            key_marker: SYNTHETIC_PSN_MARKER,
        })
    );
    let mut nonzero_pad = test_signer::sign_psn_ticket(&body, SYNTHETIC_PSN_MARKER, Some(1));
    *nonzero_pad.last_mut().unwrap() = 1;
    assert_eq!(
        DUAL_VERIFIER.verify_at(&nonzero_pad, now),
        Err(Error::InvalidSignature {
            realm: Realm::Psn,
            key_marker: SYNTHETIC_PSN_MARKER,
        })
    );

    let rpcn_exact = test_signer::sign_rpcn_ticket(&body, 0);
    assert!(DUAL_VERIFIER.verify_at(&rpcn_exact, now).is_ok());
    let rpcn_padded = test_signer::sign_rpcn_ticket(&body, 1);
    assert_eq!(
        DUAL_VERIFIER.verify_at(&rpcn_padded, now),
        Err(Error::InvalidSignature {
            realm: Realm::Rpcn,
            key_marker: *b"RPCN",
        })
    );
}

#[test]
fn unsigned_and_disabled_realm_errors_are_distinct() {
    let now = Duration::from_millis(1_500);

    let empty = Verifier::new(&[]);
    assert_eq!(
        empty.verify_at(RPCN_UNSIGNED, now),
        Err(Error::UnsignedRpcn)
    );
    assert_eq!(
        empty.verify_at(RPCN_SIGNED, now),
        Err(Error::RealmNotAllowed { realm: Realm::Rpcn })
    );
    assert_eq!(
        empty.verify_at(PSN21, now),
        Err(Error::RealmNotAllowed { realm: Realm::Psn })
    );

    let rpcn_only = Verifier::new(&RPCN_TEST_KEYS);
    assert_eq!(
        rpcn_only.verify_at(RPCN_UNSIGNED, now),
        Err(Error::UnsignedRpcn)
    );
    assert_eq!(
        rpcn_only.verify_at(PSN21, now),
        Err(Error::RealmNotAllowed { realm: Realm::Psn })
    );
}

#[test]
fn signature_check_runs_before_claim_policies_preventing_unauthenticated_oracles() {
    let expected_svc = [ServiceId::from_str_nul_padded("EXPECTED-SVC").unwrap()];
    let verifier = Verifier::new(&RPCN_TEST_KEYS)
        .allow_issuers(&[0x100])
        .allow_services(&expected_svc);

    let bad_claims_body =
        test_signer::build_body_21(0x999, 5_000, 1_000, 0, "Bad Space Name", "WRONG-SVC", None);
    let mut forged = test_signer::sign_rpcn_ticket(&bad_claims_body, 0);
    *forged.last_mut().unwrap() ^= 0x01;

    assert_eq!(
        verifier.verify_at(&forged, Duration::from_millis(99_999)),
        Err(Error::InvalidSignature {
            realm: Realm::Rpcn,
            key_marker: *b"RPCN",
        })
    );
}

#[test]
fn post_signature_time_account_online_id_issuer_and_service_policies() {
    let base_verifier = Verifier::new(&RPCN_TEST_KEYS);

    let valid_body = test_signer::build_body_21(0x100, 1_000, 2_000, 1, "Player_1", "SVC-A", None);
    let valid_ticket = test_signer::sign_rpcn_ticket(&valid_body, 0);

    assert!(
        base_verifier
            .verify_at(&valid_ticket, Duration::from_millis(1_000))
            .is_ok()
    );
    assert_eq!(
        base_verifier.verify_at(&valid_ticket, Duration::from_millis(999)),
        Err(Error::Time(TimeError::NotYetValid))
    );
    assert_eq!(
        base_verifier.verify_at(&valid_ticket, Duration::from_millis(2_000)),
        Err(Error::Time(TimeError::Expired))
    );

    let skewed = base_verifier.clock_skew(Duration::from_millis(1));
    assert!(
        skewed
            .verify_at(&valid_ticket, Duration::from_millis(999))
            .is_ok()
    );
    assert_eq!(
        skewed.verify_at(&valid_ticket, Duration::from_millis(998)),
        Err(Error::Time(TimeError::NotYetValid))
    );
    assert!(
        skewed
            .verify_at(&valid_ticket, Duration::from_millis(2_000))
            .is_ok()
    );
    assert_eq!(
        skewed.verify_at(&valid_ticket, Duration::from_millis(2_001)),
        Err(Error::Time(TimeError::Expired))
    );

    let max_body = test_signer::build_body_21(0x100, 1_000, u64::MAX, 1, "Player_1", "SVC-A", None);
    let max_ticket = test_signer::sign_rpcn_ticket(&max_body, 0);
    assert!(
        base_verifier
            .clock_skew(Duration::from_millis(1))
            .verify_at(&max_ticket, Duration::from_millis(u64::MAX))
            .is_ok()
    );
    assert!(
        base_verifier
            .clock_skew(Duration::MAX)
            .verify_at(&max_ticket, Duration::ZERO)
            .is_ok()
    );

    for (issued, expires) in [(1_000, 1_000), (2_000, 1_000)] {
        let b = test_signer::build_body_21(0x100, issued, expires, 1, "Player_1", "SVC-A", None);
        let t = test_signer::sign_rpcn_ticket(&b, 0);
        assert_eq!(
            base_verifier
                .clock_skew(Duration::from_secs(10))
                .verify_at(&t, Duration::from_millis(1_500)),
            Err(Error::Time(TimeError::InvalidRange))
        );
    }

    let zero_body = test_signer::build_body_21(0x100, 1_000, 2_000, 0, "Player_1", "SVC-A", None);
    let zero_ticket = test_signer::sign_rpcn_ticket(&zero_body, 0);
    assert_eq!(
        base_verifier.verify_at(&zero_ticket, Duration::from_millis(1_500)),
        Err(Error::ZeroAccountId)
    );
    assert!(
        base_verifier
            .allow_zero_account_id(true)
            .verify_at(&zero_ticket, Duration::from_millis(1_500))
            .is_ok()
    );

    let space_body =
        test_signer::build_body_21(0x100, 1_000, 2_000, 5, "Never Log Me", "SVC-A", None);
    let space_ticket = test_signer::sign_rpcn_ticket(&space_body, 0);
    let err = base_verifier
        .verify_at(&space_ticket, Duration::from_millis(1_500))
        .unwrap_err();
    assert_eq!(err, Error::OnlineIdPolicy);
    assert!(!err.to_string().contains("Never Log Me"));
    assert!(!format!("{err:?}").contains("Never Log Me"));
    assert!(
        base_verifier
            .require_legacy_online_id(false)
            .verify_at(&space_ticket, Duration::from_millis(1_500))
            .is_ok()
    );

    let neg_issuer_body =
        test_signer::build_body_21(0xFFFF_FFFF, 1_000, 2_000, 5, "Player_1", "SVC-A", None);
    let neg_issuer_ticket = test_signer::sign_rpcn_ticket(&neg_issuer_body, 0);
    assert_eq!(
        base_verifier
            .allow_issuers(&[0x100])
            .verify_at(&neg_issuer_ticket, Duration::from_millis(1_500)),
        Err(Error::IssuerNotAllowed {
            issuer_id: 0xFFFF_FFFF
        })
    );
    let u = base_verifier
        .verify_at(&neg_issuer_ticket, Duration::from_millis(1_500))
        .unwrap();
    assert_eq!(u.issuer_id(), 0xFFFF_FFFF);
    assert_eq!(u.issuer_id() as i32, -1);

    let empty_pattern_verifier = base_verifier.allow_service_patterns(&[""]);
    assert_eq!(
        empty_pattern_verifier.verify_at(&valid_ticket, Duration::from_millis(1_500)),
        Err(Error::ServiceMismatch)
    );
    let other_services = [ServiceId::from_str_nul_padded("OTHER-SVC").unwrap()];
    let svc_verifier = base_verifier
        .allow_services(&other_services)
        .allow_service_patterns(&["SVC-A"]);
    assert!(
        svc_verifier
            .verify_at(&valid_ticket, Duration::from_millis(1_500))
            .is_ok()
    );
}

#[test]
fn single_bit_tampering_anywhere_in_signed_body_or_signature_fails() {
    let now = Duration::from_millis(1_500);
    for raw in [PSN21, RPCN_SIGNED] {
        for idx in 0..raw.len() {
            let mut mutated = raw.to_vec();
            mutated[idx] ^= 0x01;
            assert!(
                DUAL_VERIFIER.verify_at(&mutated, now).is_err(),
                "tampered byte {idx} unexpectedly verified"
            );
        }
    }
}

#[test]
fn recover_psn_extracts_hex_coordinates_and_rejects_ambiguous_or_bad_inputs() {
    let now = Duration::from_millis(1_500);

    for (a, b) in [
        (PSN20, PSN21),
        (PSN21, PSN30),
        (PSN20, PSN30),
        (PSN30, PSN20),
    ] {
        let (x, y) = Key::recover_psn(a, b).unwrap();
        assert_eq!(x, SYNTHETIC_PSN_X_HEX);
        assert_eq!(y, SYNTHETIC_PSN_Y_HEX);
        assert_eq!(x.len(), 48);
        assert_eq!(y.len(), 48);

        let key = Key::psn(&x, &y).unwrap();
        let keys = [key];
        let verifier = Verifier::new(&keys);
        assert!(verifier.verify_at(PSN20, now).is_ok());
        assert!(verifier.verify_at(PSN21, now).is_ok());
        assert!(verifier.verify_at(PSN30, now).is_ok());
    }

    // Two dynamically signed PSN tickets with distinct nonces recover the exact same key.
    let body_1 = test_signer::build_body_21(0x100, 1_000, 2_000, 10, "Alpha_01", "SVC-1", None);
    let body_2 = test_signer::build_body_21(0x100, 1_100, 2_100, 10, "Alpha_01", "SVC-1", None);
    let dyn_1 = test_signer::sign_psn_ticket(&body_1, SYNTHETIC_PSN_MARKER, None);
    let dyn_2 = test_signer::sign_psn_ticket_alt_nonce(&body_2, SYNTHETIC_PSN_MARKER);
    let (dx, dy) = Key::recover_psn(&dyn_1, &dyn_2).unwrap();
    assert_eq!(
        (dx.as_str(), dy.as_str()),
        (SYNTHETIC_PSN_X_HEX, SYNTHETIC_PSN_Y_HEX)
    );

    // Second independent PSN signing key (`d = 1` -> `Q = G`) recovers `G` and fails cross-key recovery.
    let other_1 = test_signer::sign_psn_ticket_with(
        &test_signer::ONE_PSN,
        &test_signer::G_X_PSN,
        &test_signer::ONE_PSN,
        &body_1,
        [0xaa, 0xbb, 0xcc, 0xdd],
        None,
        false,
    );
    let other_2 = test_signer::sign_psn_ticket_with(
        &test_signer::ONE_PSN,
        &test_signer::G_X_PSN,
        &test_signer::ONE_PSN,
        &body_2,
        [0xaa, 0xbb, 0xcc, 0xdd],
        None,
        false,
    );
    let (gx, gy) = Key::recover_psn(&other_1, &other_2).unwrap();
    assert_eq!(gx, "188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012");
    assert_eq!(gy, "07192b95ffc8da78631011ed6b24cdd573f977a11e794811");
    let g_key = Key::psn(&gx, &gy).unwrap();
    assert!(Verifier::new(&[g_key]).verify_at(&other_1, now).is_ok());
    assert_eq!(
        Key::recover_psn(&dyn_1, &other_1),
        Err(RecoverError::NoMatchingKey)
    );

    // Passing the same cached ticket twice (or ECDSA malleable `n - s` twin) is rejected as ambiguous.
    assert_eq!(Key::recover_psn(PSN21, PSN21), Err(RecoverError::Ambiguous));
    assert_eq!(
        Key::recover_psn(&dyn_1, &dyn_1),
        Err(RecoverError::Ambiguous)
    );
    let dyn_1_neg_s = test_signer::sign_psn_ticket_negated_s(&body_1, SYNTHETIC_PSN_MARKER);
    assert_eq!(
        Key::recover_psn(&dyn_1, &dyn_1_neg_s),
        Err(RecoverError::Ambiguous)
    );

    // Non-PSN, malformed wire, and malformed DER signatures produce distinct redacted errors.
    assert_eq!(
        Key::recover_psn(RPCN_SIGNED, PSN21),
        Err(RecoverError::NotPsnTicket)
    );
    assert_eq!(
        Key::recover_psn(PSN21, RPCN_UNSIGNED),
        Err(RecoverError::NotPsnTicket)
    );
    assert_eq!(
        Key::recover_psn(&PSN21[..20], PSN20),
        Err(RecoverError::MalformedTicket)
    );

    let mut bad_der = PSN21.to_vec();
    let last = bad_der.len() - 10;
    bad_der[last] = 0xff;
    bad_der[last - 20] = 0xff;
    // Overwrite DER SEQUENCE tag at signature payload start.
    let sig_tag_idx = bad_der.len() - 56;
    bad_der[sig_tag_idx] = 0x31;
    assert_eq!(
        Key::recover_psn(&bad_der, PSN20),
        Err(RecoverError::InvalidSignature)
    );

    for err in [
        RecoverError::MalformedTicket,
        RecoverError::NotPsnTicket,
        RecoverError::InvalidSignature,
        RecoverError::Ambiguous,
        RecoverError::NoMatchingKey,
    ] {
        let rendered = format!("{err} | {err:?}");
        assert!(!rendered.contains("Alpha_01"));
        assert!(!rendered.contains("SVC-1"));
    }
}
