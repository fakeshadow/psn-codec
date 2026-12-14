# Current state

Version 0.3.0. Standalone zero-dependency binary ticket verifier (`Verifier::verify_at`)
returning sealed `Result<User, Error>` using `core::time::Duration` elapsed since
`UNIX_EPOCH`.
Source is split into focused modules: `key.rs`, `recover.rs`, `user.rs`, `error.rs`,
`verify.rs`, `identity.rs`, `ticket.rs`, and `crypto/{uint,hash,curve,der}.rs`.
`Key` (`Key::rpcn()`, `Key::psn(x_hex, y_hex)`, `Key::new(x, y)`) holds two `U256`
coordinates and is `Copy` and `const`-constructible; `Key::psn` parses 48-character
big-endian hex coordinate strings (`secp192r1`) in `const` or runtime contexts.
`Key::recover_psn(ticket_a, ticket_b)` provides one-time offline `secp192r1` ECDSA
public-key recovery from two distinct PSN tickets, returning `(String, String)` hex
coordinates directly compatible with `Key::psn` or a redacted `RecoverError`.
`Verifier<'a>` borrows `&'a [Key]` and policy slices with no `Vec` or `String`
allocations; `ticket.rs` parses TLVs into fixed stack arrays with zero heap allocations.
ECDSA verification (`secp192r1` + `SHA-1` over the ticket prefix for PSN;
`secp224k1` + `SHA-224` over the body section for RPCN, rejecting unsigned `[0; 4]`
RPCN fallbacks) runs before evaluating validity windows and claim policies.
`User` is owned (`'static`), constructed only after signature and policy verification,
and pairs `Realm` (`Psn` or `Rpcn`) with `AccountId` in `UserId` while retaining all
extracted ticket attributes (`online_id`, `service_id`, `version`, `key_marker`,
`serial`, `issuer_id`, `issued`, `expires`, `region`, `domain`, `status`,
`date_of_birth`, `cookie`, `entitlements`).
`Debug` and `Error` outputs redact all personal and claim values.
Public docs are `README.md` and Rustdoc; research material stays outside this tree.
3 unit tests + 27 integration tests + 2 doctests pass with `--all-features` and
`--no-default-features` on both Rust 1.99.1 and Rust 1.88.0. Formatting, Clippy,
Rustdoc (`-D warnings`), `admission` example, and `cargo package` checks pass.
Fuzz target `ticket` is updated for `Verifier::verify_at` (not run on this host).
