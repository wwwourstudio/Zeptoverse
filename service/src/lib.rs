//! Zeptoverse as a service. `engine` is the proved state machine; `crypto` binds it to real keys;
//! `journal` makes it durable and tamper-evident.
#![forbid(unsafe_code)]
pub mod approver;
pub mod bip322;
pub mod chain;
pub mod crypto;
pub mod eip712;
pub mod engine;
#[cfg(feature = "native")]
pub mod gpujob;
#[cfg(feature = "native")]
pub mod journal;
#[cfg(feature = "client")]
pub mod alerts;
#[cfg(feature = "client")]
pub mod logship;
#[cfg(feature = "client")]
pub mod pqtls;
pub mod mldsa;
pub mod risk;
pub mod webauthn;
pub mod wire;
