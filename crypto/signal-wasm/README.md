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

## Encrypted IndexedDB storage primitive

`web/signal-vault.js` is an initial browser storage primitive for encrypted serialized state. It stores a non-extractable AES-256-GCM `CryptoKey` in IndexedDB, authenticates the schema/scope/revision as additional data, and uses a revision compare-and-swap inside a read-write transaction to reject stale concurrent writers. Its tests cover restoration across vault instances, stale-writer rejection, and device isolation.

This is **not yet the libsignal persistent store**. The Rust adapter still owns an `InMemSignalProtocolStore`, and no `IdentityKeyStore`/`SessionStore`/prekey trait is backed by this vault. The current test workflow validates only the JS vault primitive. Do not treat it as proof that Signal sessions survive reload, or that it is safe to migrate live messages.

The non-extractable key is a browser-origin security boundary, not protection against malicious same-origin JavaScript or an XSS compromise. Production integration still needs an explicit recovery/device-loss model and a security review of the full application origin.
