# Status

- Signal upstream pinned to `8e12b1526f34313ca1d5a59dcea355e47caecde8`.
- The WASM adapter calls Signal's PQXDH/session and ratchet APIs. A two-device in-memory roundtrip test exists.
- Peer bundle routing checks that the bundle device ID matches the requested peer device ID and validates the registration-ID range. The regression tests now exercise a pure validation function rather than constructing `JsValue` in native tests; the previous native test crashed because `wasm-bindgen` JS values are unavailable outside a WASM runtime. The corrected CI run is pending.
- Added `web/signal-vault.js`: a browser-side encrypted IndexedDB vault for serialized state. It uses non-extractable AES-256-GCM CryptoKeys, scope/version/revision-bound additional authenticated data, and compare-and-swap commits to reject stale tabs.
- Added Node tests for persistence across vault instances, stale-writer rejection, and account/device isolation, plus a dedicated GitHub Actions workflow.
- The JavaScript vault is a storage primitive only. It is **not yet connected to the Rust `IdentityKeyStore`, `SessionStore`, `PreKeyStore`, `SignedPreKeyStore`, or `KyberPreKeyStore` traits**. It does not yet persist actual libsignal records.
- The Rust adapter still uses `InMemSignalProtocolStore`; identity, prekeys, and ratchet state are lost when the WASM instance is recreated.
- Full public bundle inventory/replenishment, identity fingerprint verification, browser integration, WordPress migration, and two-browser acceptance tests remain incomplete.
- The bridge is not wired into the WordPress plugin and must not receive live chat traffic.
- Do not claim production Signal PQXDH is enabled until the durable Rust store, complete bundle verification, two-browser acceptance tests, and migration checks pass.
