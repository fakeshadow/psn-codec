use core::time::Duration;
use psn_codec::{
    BirthDate, Error, FormatError, Key, Realm, SceNpId, User, VERSION_20, VERSION_21, VERSION_30,
    Verifier,
};

const PSN20: &[u8] = include_bytes!("fixtures/psn20-synthetic.bin");
const PSN21: &[u8] = include_bytes!("fixtures/psn21-synthetic.bin");
const PSN30: &[u8] = include_bytes!("fixtures/psn30-synthetic.bin");
const RPCN_SIGNED: &[u8] = include_bytes!("fixtures/rpcn21-signed.bin");
const RPCN_UNSIGNED: &[u8] = include_bytes!("fixtures/rpcn21-unsigned.bin");

const KEYS: [Key; 2] = [
    match Key::new(
        &[
            0x0e, 0x70, 0x7e, 0x96, 0xe8, 0xc1, 0x72, 0x4d, 0xfd, 0x34, 0xb2, 0xdc, 0x9d, 0x55,
            0xdb, 0x33, 0x09, 0x5e, 0xba, 0xc3, 0x58, 0x6b, 0xa5, 0x5c, 0x94, 0x3d, 0xa8, 0x20,
        ],
        &[
            0x40, 0xae, 0x87, 0xfd, 0x51, 0x72, 0x4e, 0x46, 0x43, 0x62, 0x5b, 0xc7, 0x70, 0x4c,
            0x43, 0xdc, 0xb2, 0xc2, 0xfb, 0xb2, 0x71, 0x3a, 0xf6, 0x6d, 0xfb, 0x06, 0x43, 0x18,
        ],
    ) {
        Ok(k) => k,
        Err(_) => panic!(),
    },
    match Key::psn(
        "000fe92268208b108c762ddb4c67ebac11e8238eaec230ff",
        "4416336a25ac2cd27eeaedef4affbe0d86cef4981abb7089",
    ) {
        Ok(k) => k,
        Err(_) => panic!(),
    },
];

const VERIFIER: Verifier<'static> = Verifier::new(&KEYS);

fn fix_declared_len(v: &mut [u8]) {
    let len = (v.len() - 8) as u32;
    v[4..8].copy_from_slice(&len.to_be_bytes());
}

#[test]
fn types_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Verifier<'_>>();
    assert_send_sync::<User>();
    assert_send_sync::<Error>();
    assert_send_sync::<Key>();
}

#[test]
fn every_truncated_prefix_of_every_fixture_is_malformed() {
    let now = Duration::from_millis(1_500);
    for raw in [PSN20, PSN21, PSN30, RPCN_SIGNED, RPCN_UNSIGNED] {
        for n in 0..raw.len() {
            let err = VERIFIER.verify_at(&raw[..n], now).unwrap_err();
            assert!(
                matches!(err, Error::MalformedTicket { .. }),
                "prefix {n} produced {err:?}"
            );
        }
    }
}

#[test]
fn header_version_size_and_section_layout_defects_report_exact_reasons() {
    let now = Duration::from_millis(1_500);

    let huge = vec![0x21u8; 65_537];
    assert_eq!(
        VERIFIER.verify_at(&huge, now),
        Err(Error::MalformedTicket {
            reason: FormatError::SizeLimitExceeded,
            offset: 0,
            version: Some(0x2121_2121),
        })
    );

    assert_eq!(
        VERIFIER.verify_at(&[0x41, 0x00, 0x00, 0x00], now),
        Err(Error::MalformedTicket {
            reason: FormatError::UnsupportedVersion,
            offset: 0,
            version: Some(0x4100_0000),
        })
    );

    let mut bad_len = PSN21.to_vec();
    bad_len[7] ^= 1;
    assert_eq!(
        VERIFIER.verify_at(&bad_len, now),
        Err(Error::MalformedTicket {
            reason: FormatError::DeclaredLengthMismatch,
            offset: 4,
            version: Some(VERSION_21),
        })
    );

    let mut bad_sec = PSN21.to_vec();
    bad_sec[8] = 0x40;
    assert_eq!(
        VERIFIER.verify_at(&bad_sec, now),
        Err(Error::MalformedTicket {
            reason: FormatError::InvalidSectionLayout,
            offset: 8,
            version: Some(VERSION_21),
        })
    );

    for (raw, ver) in [(PSN20, VERSION_20), (PSN30, VERSION_30)] {
        let mut wrong_family = raw.to_vec();
        let body_len = usize::from(u16::from_be_bytes([raw[10], raw[11]]));
        let marker_at = 12 + body_len + 8;
        wrong_family[marker_at..marker_at + 4].copy_from_slice(b"RPCN");
        assert_eq!(
            VERIFIER.verify_at(&wrong_family, now),
            Err(Error::MalformedTicket {
                reason: FormatError::InvalidSectionLayout,
                offset: marker_at,
                version: Some(ver),
            })
        );
    }
}

#[test]
fn unsigned_rpcn_convention_is_exact_not_any_zero_key_marker() {
    let now = Duration::from_millis(1_500);

    let mut changed = RPCN_UNSIGNED.to_vec();
    *changed.last_mut().unwrap() = 1;
    assert_eq!(
        VERIFIER.verify_at(&changed, now),
        Err(Error::InvalidSignature {
            realm: Realm::Psn,
            key_marker: [0; 4],
        })
    );

    let mut shorter = RPCN_UNSIGNED.to_vec();
    shorter.pop();
    let body_len = usize::from(u16::from_be_bytes([shorter[10], shorter[11]]));
    let footer_at = 12 + body_len;
    let footer_len = (shorter.len() - footer_at - 4) as u16;
    shorter[footer_at + 2..footer_at + 4].copy_from_slice(&footer_len.to_be_bytes());
    let sig_len = (shorter.len() - (footer_at + 16)) as u16;
    shorter[footer_at + 14..footer_at + 16].copy_from_slice(&sig_len.to_be_bytes());
    fix_declared_len(&mut shorter);
    assert_eq!(
        VERIFIER.verify_at(&shorter, now),
        Err(Error::InvalidSignature {
            realm: Realm::Psn,
            key_marker: [0; 4],
        })
    );
}

#[test]
fn body_utf8_padding_and_online_id_width_defects_are_rejected_as_malformed() {
    let now = Duration::from_millis(1_500);

    let mut bad_utf8 = RPCN_SIGNED.to_vec();
    bad_utf8[84] = 0xff;
    assert!(matches!(
        VERIFIER.verify_at(&bad_utf8, now),
        Err(Error::MalformedTicket {
            reason: FormatError::InvalidText,
            ..
        })
    ));

    let mut bad_pad = RPCN_SIGNED.to_vec();
    bad_pad[115] = b'X';
    assert!(matches!(
        VERIFIER.verify_at(&bad_pad, now),
        Err(Error::MalformedTicket {
            reason: FormatError::InvalidPadding,
            ..
        })
    ));

    let mut overlong_name = RPCN_SIGNED.to_vec();
    overlong_name[84..101].fill(b'A');
    assert!(matches!(
        VERIFIER.verify_at(&overlong_name, now),
        Err(Error::MalformedTicket {
            reason: FormatError::InvalidWidth,
            ..
        })
    ));
}

#[test]
fn debug_and_error_outputs_are_strictly_redacted() {
    let now = Duration::from_millis(1_500);
    let psn_user = VERIFIER.verify_at(PSN30, now).unwrap();
    let rpcn_user = VERIFIER.verify_at(RPCN_SIGNED, now).unwrap();

    let formatted = [
        format!("{psn_user:?}"),
        format!("{rpcn_user:?}"),
        format!("{:?}", psn_user.id()),
        format!("{:?}", psn_user.account_id()),
        format!("{:?}", psn_user.online_id()),
        format!("{:?}", SceNpId::from(*psn_user.online_id())),
        format!("{:?}", psn_user.service_id()),
        format!("{:?}", psn_user.date_of_birth()),
        format!(
            "{:?}",
            BirthDate {
                year: 2000,
                month: 2,
                day: 29
            }
        ),
        format!("{VERIFIER:?}"),
        format!("{:?}", KEYS[0]),
    ];
    for text in formatted {
        assert!(!text.contains("Synthetic_User"));
        assert!(!text.contains("Test_Player"));
        assert!(!text.contains("123456"));
        assert!(!text.contains("TEST-PSN-SERVICE"));
        assert!(!text.contains("TEST-SERVICE"));
        assert!(!text.contains("official-layout-test"));
        assert!(!text.contains("2000"));
    }
}

#[test]
fn deterministic_mutation_and_arbitrary_byte_campaign_never_panics() {
    let now = Duration::from_millis(1_500);
    let mut seed = 0x70a1_66e0_u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for iteration in 0..25_000 {
        let mut buf = match iteration % 3 {
            0 => PSN21.to_vec(),
            1 => RPCN_SIGNED.to_vec(),
            _ => (0..(next() % 512)).map(|_| next() as u8).collect(),
        };
        for _ in 0..1 + next() % 6 {
            if !buf.is_empty() {
                let i = (next() as usize) % buf.len();
                buf[i] = next() as u8;
            }
        }
        let _ = VERIFIER.verify_at(&buf, now);
    }
}
