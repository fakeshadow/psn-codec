#![no_main]
use core::time::Duration;
use libfuzzer_sys::fuzz_target;
use psn_codec::{Key, Verifier};

const KEYS: [Key; 2] = [
    Key::rpcn(),
    match Key::psn(
        "000fe92268208b108c762ddb4c67ebac11e8238eaec230ff",
        "4416336a25ac2cd27eeaedef4affbe0d86cef4981abb7089",
    ) {
        Ok(k) => k,
        Err(_) => panic!(),
    },
];

const VERIFIER: Verifier<'static> = Verifier::new(&KEYS).clock_skew(Duration::from_secs(30));

fuzz_target!(|data: &[u8]| {
    let _ = VERIFIER.verify_at(data, Duration::from_millis(1_500));
});
