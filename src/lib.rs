#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
//! Standalone PSN and RPCN binary ticket verification.
//!
//! Construct a `const` or borrowed slice of [`Key`]s (`Key::rpcn()`, `Key::psn(...)`,
//! or `Key::new(...)`), build a [`Verifier`], and call [`Verifier::verify_at`] with
//! the raw ticket slice `&[u8]` and the current Unix-epoch [`Duration`](core::time::Duration):
//!
//! ```
//! use core::time::Duration;
//! use psn_codec::{Error, Key, Realm, ServiceId, Verifier};
//!
//! const SERVICES: [ServiceId; 2] = [
//!     match ServiceId::from_str_nul_padded("TEST-SERVICE") {
//!         Ok(s) => s,
//!         Err(_) => panic!(),
//!     },
//!     match ServiceId::from_str_nul_padded("TEST-PSN-SERVICE") {
//!         Ok(s) => s,
//!         Err(_) => panic!(),
//!     },
//! ];
//!
//! let keys = [
//!     Key::rpcn(),
//!     Key::new(
//!         &[
//!             0x0e, 0x70, 0x7e, 0x96, 0xe8, 0xc1, 0x72, 0x4d, 0xfd, 0x34, 0xb2, 0xdc, 0x9d, 0x55,
//!             0xdb, 0x33, 0x09, 0x5e, 0xba, 0xc3, 0x58, 0x6b, 0xa5, 0x5c, 0x94, 0x3d, 0xa8, 0x20,
//!         ],
//!         &[
//!             0x40, 0xae, 0x87, 0xfd, 0x51, 0x72, 0x4e, 0x46, 0x43, 0x62, 0x5b, 0xc7, 0x70, 0x4c,
//!             0x43, 0xdc, 0xb2, 0xc2, 0xfb, 0xb2, 0x71, 0x3a, 0xf6, 0x6d, 0xfb, 0x06, 0x43, 0x18,
//!         ],
//!     )
//!     .unwrap(),
//!     Key::psn(
//!         "000fe92268208b108c762ddb4c67ebac11e8238eaec230ff",
//!         "4416336a25ac2cd27eeaedef4affbe0d86cef4981abb7089",
//!     )
//!     .unwrap(),
//! ];
//!
//! let verifier = Verifier::new(&keys).allow_services(&SERVICES);
//! let now = Duration::from_millis(1_500);
//!
//! let unsigned = include_bytes!("../tests/fixtures/rpcn21-unsigned.bin");
//! assert_eq!(verifier.verify_at(unsigned, now), Err(Error::UnsignedRpcn));
//!
//! let rpcn_user = verifier
//!     .verify_at(include_bytes!("../tests/fixtures/rpcn21-signed.bin"), now)
//!     .unwrap();
//! assert_eq!(rpcn_user.realm(), Realm::Rpcn);
//!
//! let psn_user = verifier
//!     .verify_at(include_bytes!("../tests/fixtures/psn21-synthetic.bin"), now)
//!     .unwrap();
//! assert_eq!(psn_user.realm(), Realm::Psn);
//! assert_ne!(rpcn_user.id(), psn_user.id());
//! ```

extern crate alloc;

mod crypto;
mod error;
pub mod identity;
mod key;
mod recover;
mod ticket;
mod user;
mod verify;

pub use error::{Error, FormatError, TimeError};
pub use identity::{AccountId, OnlineId, SceNpId, ServiceId};
pub use key::{InvalidKey, Key};
pub use recover::RecoverError;
pub use user::{BirthDate, Realm, User, UserId, VERSION_20, VERSION_21, VERSION_30};
pub use verify::Verifier;
