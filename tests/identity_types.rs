use core::time::Duration;
use psn_codec::identity::{IdentityError, is_legacy_online_id};
use psn_codec::{AccountId, Key, OnlineId, Realm, SceNpId, ServiceId, UserId, Verifier};

#[test]
fn verified_user_exposes_owned_identity_types_without_lifetimes() {
    let key = Key::new(
        &[
            0x0e, 0x70, 0x7e, 0x96, 0xe8, 0xc1, 0x72, 0x4d, 0xfd, 0x34, 0xb2, 0xdc, 0x9d, 0x55,
            0xdb, 0x33, 0x09, 0x5e, 0xba, 0xc3, 0x58, 0x6b, 0xa5, 0x5c, 0x94, 0x3d, 0xa8, 0x20,
        ],
        &[
            0x40, 0xae, 0x87, 0xfd, 0x51, 0x72, 0x4e, 0x46, 0x43, 0x62, 0x5b, 0xc7, 0x70, 0x4c,
            0x43, 0xdc, 0xb2, 0xc2, 0xfb, 0xb2, 0x71, 0x3a, 0xf6, 0x6d, 0xfb, 0x06, 0x43, 0x18,
        ],
    )
    .unwrap();
    let keys = [Key::rpcn(), key];
    let verifier = Verifier::new(&keys);

    let (id, account, online, service) = {
        let raw = include_bytes!("fixtures/rpcn21-signed.bin").to_vec();
        let user = verifier
            .verify_at(&raw, Duration::from_millis(1_500))
            .unwrap();
        (
            user.id(),
            user.account_id(),
            *user.online_id(),
            *user.service_id(),
        )
    };
    assert_eq!(id.realm, Realm::Rpcn);
    assert_eq!(id.account_id, account);
    assert_eq!(u64::from(account), 0x0102_0304_0506_0708);
    assert_eq!(online.as_str(), "Test_Player");
    assert!(SceNpId::from(online).platform_bytes().is_none());
    assert_eq!(service.as_str().unwrap(), "TEST-SERVICE");
    assert_eq!(service.as_bytes().len(), 24);
}

#[test]
fn online_id_width_is_separate_from_service_registration_policy() {
    assert!(OnlineId::try_from("1234567890123456").is_ok());
    assert!(OnlineId::try_from("").is_ok());
    assert_eq!(
        OnlineId::try_from("12345678901234567").unwrap_err(),
        IdentityError::OnlineIdTooLong { actual: 17 }
    );
    assert_eq!(
        OnlineId::try_from("A\0B").unwrap_err(),
        IdentityError::InvalidPadding
    );
    assert!(!is_legacy_online_id(
        OnlineId::try_from("A").unwrap().as_str()
    ));
}

#[test]
fn sce_np_id_preserves_every_byte_and_does_not_imply_account_number() {
    let mut raw = [0xa5; 36];
    raw[..7].copy_from_slice(b"Alice\0\xff");
    let id = SceNpId::try_from(&raw[..]).unwrap();
    assert_eq!(id.online_id().as_str(), "Alice");
    assert_eq!(id.platform_bytes(), Some(&raw));
    assert_eq!(id.handle_bytes(), Some(&raw[..20]));
    assert_eq!(id.option_bytes(), Some(&[0xa5; 8][..]));
    assert_eq!(id.reserved_bytes(), Some(&[0xa5; 8][..]));
    assert_ne!(id.platform_bytes().unwrap().as_ptr(), raw.as_ptr());
    let mut other = raw;
    other[20] ^= 1;
    assert_ne!(id, SceNpId::try_from(&other[..]).unwrap());
    assert_eq!(
        id.online_id(),
        SceNpId::try_from(&other[..]).unwrap().online_id()
    );
}

#[test]
fn sce_np_id_rejects_bad_width_unterminated_and_invalid_name_encoding() {
    for len in 0..36 {
        assert!(SceNpId::try_from(&[0; 36][..len]).is_err());
    }
    assert!(SceNpId::try_from(&[0; 37][..]).is_err());
    assert_eq!(
        SceNpId::try_from(&[b'A'; 36][..]).unwrap_err(),
        IdentityError::MissingTerminator
    );
    let mut raw = [0; 36];
    raw[0] = 255;
    assert_eq!(
        SceNpId::try_from(&raw[..]).unwrap_err(),
        IdentityError::InvalidUtf8
    );
    raw[..16].fill(b'A');
    raw[16] = 0;
    assert_eq!(
        SceNpId::try_from(&raw[..])
            .unwrap()
            .online_id()
            .as_str()
            .len(),
        16
    );
}

#[test]
fn service_ids_preserve_binary_values_and_validate_text_only_on_request() {
    assert!(ServiceId::try_from(&[0; 23][..]).is_err());
    let raw = [0xff; 24];
    let id = ServiceId::from(raw);
    assert_eq!(id.as_bytes(), &raw);
    assert_eq!(id.as_str(), Err(IdentityError::InvalidUtf8));
    assert!(!id.contains("A"));
    let mut raw = [0; 24];
    raw[0] = b'A';
    raw[23] = b'B';
    assert_eq!(
        ServiceId::from(raw).as_str(),
        Err(IdentityError::InvalidPadding)
    );
    assert!(!ServiceId::from(raw).contains("A"));
}

#[test]
fn account_id_zero_check_is_const_and_explicit() {
    const fn check_zero(id: AccountId) -> bool {
        id.is_zero()
    }
    assert!(check_zero(AccountId::from(0)));
    assert!(!check_zero(AccountId::from(1)));
    assert!(!AccountId::from(u64::MAX).is_zero());
}

#[test]
fn service_id_nul_padded_construction_ordering_and_partial_matching() {
    const US: ServiceId = match ServiceId::from_str_nul_padded("UP1004-BLUS30442_00") {
        Ok(id) => id,
        Err(_) => panic!("valid service id"),
    };
    const EU: ServiceId = match ServiceId::from_str_nul_padded("EP1004-BLES00652_00") {
        Ok(id) => id,
        Err(_) => panic!("valid service id"),
    };
    const JP: ServiceId = match ServiceId::from_str_nul_padded("JP0604-BLJS10046_00") {
        Ok(id) => id,
        Err(_) => panic!("valid service id"),
    };

    assert_eq!(US.as_str(), Ok("UP1004-BLUS30442_00"));
    assert_eq!(&US.as_bytes()[..19], b"UP1004-BLUS30442_00");
    assert_eq!(&US.as_bytes()[19..], &[0; 5]);

    let empty = ServiceId::from_str_nul_padded("").unwrap();
    assert_eq!(empty.as_bytes(), &[0; 24]);
    assert_eq!(empty.as_str(), Ok(""));
    assert!(!empty.contains(""));

    let full = ServiceId::from_str_nul_padded("UP0001-BLUS30001_00-0000").unwrap();
    assert_eq!(full.as_str(), Ok("UP0001-BLUS30001_00-0000"));
    assert!(full.contains("BLUS30001"));
    assert!(full.contains("0000"));

    let utf8 = ServiceId::from_str_nul_padded("ÜP-123").unwrap();
    assert_eq!(utf8.as_str(), Ok("ÜP-123"));
    assert!(utf8.contains("ÜP"));

    let too_long = "1234567890123456789012345";
    let err = ServiceId::from_str_nul_padded(too_long).unwrap_err();
    assert_eq!(err, IdentityError::ServiceIdTooLong { actual: 25 });
    assert!(!err.to_string().contains(too_long));
    assert_eq!(
        ServiceId::from_str_nul_padded("ééééééééééééé").unwrap_err(),
        IdentityError::ServiceIdTooLong { actual: 26 }
    );
    assert_eq!(
        ServiceId::from_str_nul_padded("A\0B").unwrap_err(),
        IdentityError::InvalidPadding
    );
    assert_eq!(
        ServiceId::from_str_nul_padded("\0").unwrap_err(),
        IdentityError::InvalidPadding
    );

    assert!(US.contains("BLUS30442"));
    assert!(US.contains("UP1004-BLUS30442_00"));
    assert!(!US.contains("blus30442"));
    assert!(!US.contains(""));
    assert!(!US.contains("BLUS30442\0"));

    let mut bad_padding = *US.as_bytes();
    bad_padding[23] = b'X';
    assert!(!ServiceId::from(bad_padding).contains("BLUS30442"));

    let allowed = std::collections::BTreeSet::from([US, EU, JP]);
    assert!(allowed.contains(&EU));
    assert!(!allowed.contains(&full));
    assert!(EU < JP && JP < US);
}

#[test]
fn identity_and_user_id_debug_formatting_is_redacted() {
    let mut raw = [0; 36];
    raw[..5].copy_from_slice(b"Alice");
    let id = SceNpId::try_from(&raw[..]).unwrap();
    let service = [b'S'; 24];
    let uid = UserId {
        realm: Realm::Psn,
        account_id: AccountId::from(123_456_789),
    };
    for text in [
        format!("{:?}", OnlineId::try_from("Alice").unwrap()),
        format!("{id:?}"),
        format!("{:?}", AccountId::from(123_456_789)),
        format!("{uid:?}"),
        format!("{:?}", ServiceId::from(service)),
    ] {
        assert!(!text.contains("Alice"));
        assert!(!text.contains("123456789"));
        assert!(!text.contains("SSSS"));
    }
}

#[test]
fn name_only_np_identity_has_no_fabricated_platform_bytes() {
    let name = OnlineId::try_from("Alice").unwrap();
    let id = SceNpId::from(name);
    assert_eq!(id.online_id(), &name);
    assert!(id.platform_bytes().is_none());
    assert!(id.handle_bytes().is_none());
    assert!(id.option_bytes().is_none());
    assert!(id.reserved_bytes().is_none());
    let mut wire = [0; 36];
    wire[..5].copy_from_slice(b"Alice");
    let complete = SceNpId::try_from(&wire[..]).unwrap();
    assert_eq!(id.online_id(), complete.online_id());
    assert_ne!(id, complete);
}

#[test]
fn identities_copy_input_and_are_independent_of_later_input_mutation() {
    fn assert_copy<T: Copy>() {}
    assert_copy::<AccountId>();
    assert_copy::<OnlineId>();
    assert_copy::<ServiceId>();
    assert_copy::<SceNpId>();
    assert_copy::<UserId>();
    assert_copy::<Realm>();
    assert_copy::<Key>();
    assert_copy::<Verifier<'_>>();

    let mut name = String::from("Alice");
    let online = OnlineId::try_from(name.as_str()).unwrap();
    name.clear();
    assert_eq!(online.as_str(), "Alice");

    let mut wire = [0xa5; 36];
    wire[..6].copy_from_slice(b"Alice\0");
    let expected = wire;
    let id = SceNpId::try_from(&wire[..]).unwrap();
    let copy = id;
    wire.fill(0);
    assert_eq!(id.platform_bytes(), Some(&expected));
    assert_eq!(copy, id);

    let mut service = [b'S'; 24];
    let id = ServiceId::try_from(&service[..]).unwrap();
    service.fill(0);
    assert_eq!(id.as_bytes(), &[b'S'; 24]);
}
