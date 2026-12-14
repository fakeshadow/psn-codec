# psn-codec

Standalone PSN and RPCN binary ticket verification in safe Rust with zero runtime
dependencies.

```rust
use core::time::Duration;
use psn_codec::{Error, Key, ServiceId, User, Verifier};
use std::time::{SystemTime, UNIX_EPOCH};

const KEYS: [Key; 2] = [
    Key::rpcn(),
    match Key::psn(
        "39c62d061d4ee35c5f3f7531de0af3cf918346526edac727",
        "a5d578b55113e612bf1878d4cc939d61a41318403b5bdf86",
    ) {
        Ok(k) => k,
        Err(_) => panic!("valid PSN public key"),
    },
];

const SERVICES: [ServiceId; 1] = [
    match ServiceId::from_str_nul_padded("UP1004-BLUS30442_00") {
        Ok(s) => s,
        Err(_) => panic!("valid service ID"),
    },
];

const VERIFIER: Verifier<'static> = Verifier::new(&KEYS)
    .allow_services(&SERVICES)
    .allow_issuers(&[0x100])
    .clock_skew(Duration::from_secs(30));

fn authenticate(raw_ticket: &[u8]) -> Result<User, Error> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after Unix epoch");
    VERIFIER.verify_at(raw_ticket, now)
}
```

## Recovering a Title's PSN Public Key (One-Time Setup)

PS3 game binaries do not embed Sony's per-title `secp192r1` ticket public key. During
initial server bring-up, capture two distinct genuine PSN tickets from your own PS3
(sign out and back into PSN between logins so the console does not resend a cached
ticket) and recover the `(x, y)` hex coordinates offline with `Key::recover_psn`:

```rust,no_run
use psn_codec::Key;

let (x_hex, y_hex) = Key::recover_psn(&captured_ticket_1, &captured_ticket_2)?;
println!("x: {x_hex}\ny: {y_hex}");
# Ok::<(), psn_codec::RecoverError>(())
```

Store those 48-character hex strings in configuration or `const` source and pass them
to `Key::psn(x, y)` in your server. Never auto-recover keys from untrusted client
traffic at runtime.

## Verification Model

`Key` (`Key::rpcn()`, `Key::psn(x, y)`, `Key::new(x, y)`) and `Verifier` are `Copy`,
`Send + Sync`, `const`-constructible, and perform zero heap allocations during parsing
and signature verification. Calling `verifier.verify_at(raw, now)` runs in strict order:

1. **Wire layout validation:** Checks header version (`0x2100_0000` PSN 2.0,
   `0x2101_0000` PSN 2.1 / RPCN 2.1, `0x3100_0000` PSN 3.0), exact payload length,
   TLV boundaries, field widths, UTF-8 text, and zero padding.
2. **Realm and signature verification:** Rejects unsigned `[0; 4]` RPCN fallback
   tickets (`Error::UnsignedRpcn`), checks that `keys` includes at least one key on
   the ticket realm's curve (`Error::RealmNotAllowed`), and verifies ECDSA
   (`secp224k1` + `SHA-224` over the body section for `Realm::Rpcn`; `secp192r1` +
   `SHA-1` over the ticket prefix for `Realm::Psn`).
3. **Claim policy:** Enforces the validity window (`issued` / `expires` against
   `now` and `clock_skew`), non-zero `AccountId`, legacy `OnlineId` alphabet
   (`3..=16` ASCII `[A-Za-z0-9_-]`), and any configured `issuer_id` or `ServiceId`
   filters. Claim-level errors are unreachable until ECDSA verification succeeds.

## Supplying `now`

`verify_at` takes `core::time::Duration` representing wall-clock time elapsed since
`1970-01-01T00:00:00Z` (`UNIX_EPOCH`):

- With `std`: `SystemTime::now().duration_since(UNIX_EPOCH)?`
- In `no_std` or deterministic tests: `Duration::from_millis(unix_ms)` or
  `Duration::from_secs(unix_secs)`

## Collision-Safe Identity (`User` and `UserId`)

`User` is sealed and owned (`'static`), constructible only by `Verifier::verify_at`.
Because official PSN and RPCN allocate numeric `AccountId`s and `OnlineId`s
independently, always key sessions and persistence by `user.id()` (`UserId`, which
pairs `Realm` and `AccountId`) rather than bare `AccountId` or `OnlineId`.

`User` exposes all extracted ticket fields (`id`, `realm`, `account_id`,
`online_id`, `service_id`, `version`, `key_marker`, `serial`, `issuer_id`,
`issued`, `expires`, `region`, `domain`, `status`, `date_of_birth`, `cookie`, and
`entitlements`). All `Debug` and `Error` formatting redacts personal and claim values.

## Build & Compatibility

Default `std` is optional; `--no-default-features` uses `no_std` plus `alloc`.
Rust `1.88` or newer is required, and `unsafe` code is forbidden.

```text
cargo test --all-features --locked
cargo test --no-default-features --locked
cargo run --example admission --locked
```

MIT licensed.
