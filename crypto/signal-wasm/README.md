# Signal WebAssembly adapter (integration stage)

This crate calls the pinned Signal Rust protocol implementation for PQXDH session setup and its current ratcheting/message API. It is not wired into the WordPress plugin yet.

**Not production-ready:** the first adapter uses Signal's in-memory stores. It is a protocol API integration spike only. Reloading the page loses device identity, prekeys, and ratchet state. The public bundle export is not complete until local prekey records are safely stored and emitted. Do not route real chat messages through this crate.

Required before production integration:
- encrypted IndexedDB-backed implementations of Signal's storage traits;
- atomic session/prekey/identity commits;
- authenticated device identity and key-change verification;
- one-time prekey inventory, replenishment, and replay protection;
- restore/restart, two-browser, out-of-order, replay, tampering, and downgrade tests;
- wasm-bindgen packaging, plugin loading, and an explicit protocol migration;
- no legacy fallback after PQXDH negotiation failure.
