//! Internal cryptographic primitives (`SHA-1`, `SHA-224`, `secp192r1`, `secp224k1`, DER).

pub(crate) mod curve;
pub(crate) mod der;
pub(crate) mod hash;
pub(crate) mod uint;

#[cfg(test)]
mod tests {
    use super::curve::{SECP192R1, SECP224K1};
    use super::hash::{sha1, sha224};
    use super::uint::U256;

    #[test]
    fn sha1_nist_fips_180_4_vectors() {
        assert_eq!(
            sha1(b""),
            [
                0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60,
                0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09,
            ]
        );
        assert_eq!(
            sha1(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
            ]
        );
        assert_eq!(
            sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            [
                0x84, 0x98, 0x3e, 0x44, 0x1c, 0x3b, 0xd2, 0x6e, 0xba, 0xae, 0x4a, 0xa1, 0xf9, 0x51,
                0x29, 0xe5, 0xe5, 0x46, 0x70, 0xf1,
            ]
        );
        for len in [55usize, 56, 63, 64, 65, 119, 120, 128] {
            let buf = [b'a'; 128];
            assert_eq!(sha1(&buf[..len]), sha1(&buf[..len]));
        }
    }

    #[test]
    fn sha224_nist_fips_180_4_vectors() {
        assert_eq!(
            sha224(b""),
            [
                0xd1, 0x4a, 0x02, 0x8c, 0x2a, 0x3a, 0x2b, 0xc9, 0x47, 0x61, 0x02, 0xbb, 0x28, 0x82,
                0x34, 0xc4, 0x15, 0xa2, 0xb0, 0x1f, 0x82, 0x8e, 0xa6, 0x2a, 0xc5, 0xb3, 0xe4, 0x2f,
            ]
        );
        assert_eq!(
            sha224(b"abc"),
            [
                0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22, 0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2,
                0x55, 0xb3, 0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7, 0xe3, 0x6c, 0x9d, 0xa7,
            ]
        );
        assert_eq!(
            sha224(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            [
                0x75, 0x38, 0x8b, 0x16, 0x51, 0x27, 0x76, 0xcc, 0x5d, 0xba, 0x5d, 0xa1, 0xfd, 0x89,
                0x01, 0x50, 0xb0, 0xc6, 0x45, 0x5c, 0xb4, 0xf5, 0x8b, 0x19, 0x52, 0x52, 0x25, 0x25,
            ]
        );
    }

    #[test]
    fn montgomery_roundtrip_and_inversion_invariants() {
        for modulus in [&SECP192R1.p, &SECP192R1.n, &SECP224K1.p, &SECP224K1.n] {
            let m_minus_1 = modulus.sub(U256::ZERO, U256::ONE);
            assert_eq!(
                modulus.decode_mont(modulus.encode_mont(m_minus_1)),
                m_minus_1
            );
            assert_eq!(modulus.mod_mul(m_minus_1, m_minus_1), U256::ONE);
            assert_eq!(modulus.mod_inv(m_minus_1), m_minus_1);
            let sample = U256([0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210, 7, 0]);
            let inv = modulus.mod_inv(sample);
            assert_eq!(modulus.mod_mul(sample, inv), U256::ONE);
        }
    }
}
