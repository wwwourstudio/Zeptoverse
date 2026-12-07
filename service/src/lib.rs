//! Zeptoverse as a service. `engine` is the proved state machine; `crypto` binds it to real keys;
//! `journal` makes it durable and tamper-evident.
pub mod crypto;
pub mod engine;
pub mod journal;
pub mod wire;
