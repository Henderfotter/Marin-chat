//! Compile-time feasibility probe for the pinned Signal protocol API.
//!
//! This crate intentionally exports no JavaScript bindings and handles no
//! user keys. It proves only that public session establishment and message
//! APIs can be consumed from an external crate. The next stage is an opaque
//! WASM session/store adapter plus browser persistence and interoperability tests.

pub use libsignal_protocol::{
    IdentityKeyPair,
    PreKeyBundle,
    SessionRecord,
    initialize_alice_session_record,
    initialize_bob_session_record,
    message_decrypt,
    message_encrypt,
};
