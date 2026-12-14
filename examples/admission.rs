use core::time::Duration;
use psn_codec::{Error, Key, Realm, ServiceId, UserId, Verifier};
use std::collections::HashMap;

const KEYS: [Key; 3] = [
    Key::rpcn(),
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
        Err(_) => panic!("valid synthetic RPCN key"),
    },
    match Key::psn(
        "000fe92268208b108c762ddb4c67ebac11e8238eaec230ff",
        "4416336a25ac2cd27eeaedef4affbe0d86cef4981abb7089",
    ) {
        Ok(k) => k,
        Err(_) => panic!("valid synthetic PSN key"),
    },
];

const SERVICES: [ServiceId; 1] = [match ServiceId::from_str_nul_padded("TEST-SERVICE") {
    Ok(s) => s,
    Err(_) => panic!("valid service"),
}];

const VERIFIER: Verifier<'static> = Verifier::new(&KEYS)
    .allow_services(&SERVICES)
    .allow_service_patterns(&["PSN-SERVICE"])
    .allow_issuers(&[0x100])
    .clock_skew(Duration::from_secs(5));

fn main() {
    let now = Duration::from_millis(1_500);

    let unsigned = include_bytes!("../tests/fixtures/rpcn21-unsigned.bin");
    assert_eq!(VERIFIER.verify_at(unsigned, now), Err(Error::UnsignedRpcn));

    let mut sessions: HashMap<UserId, String> = HashMap::new();
    for (raw, expected_realm) in [
        (
            include_bytes!("../tests/fixtures/rpcn21-signed.bin").as_slice(),
            Realm::Rpcn,
        ),
        (
            include_bytes!("../tests/fixtures/psn20-synthetic.bin").as_slice(),
            Realm::Psn,
        ),
        (
            include_bytes!("../tests/fixtures/psn21-synthetic.bin").as_slice(),
            Realm::Psn,
        ),
        (
            include_bytes!("../tests/fixtures/psn30-synthetic.bin").as_slice(),
            Realm::Psn,
        ),
    ] {
        let user = VERIFIER.verify_at(raw, now).expect("valid signed fixture");
        assert_eq!(user.realm(), expected_realm);
        sessions.insert(user.id(), user.online_id().as_str().to_owned());
    }
    assert_eq!(sessions.len(), 2);
}
