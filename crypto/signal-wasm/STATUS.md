# Status

- Signal upstream is pinned to `8e12b1526f34313ca1d5a59dcea355e47caecde8`, with the upstream audit workflow passing.
- The adapter has passed the WebAssembly build and two-device in-memory PQXDH plus bidirectional ratchet roundtrip on earlier commits (workflow runs `52218086705` and `52218096030`).
- Peer bundle routing validates device ID and registration-ID range before decoding the bundle.
- The encrypted IndexedDB vault uses non-extractable AES-256-GCM CryptoKeys, scope/schema/revision-bound AAD, and compare-and-swap commits. Existing vault persistence/isolation/stale-writer tests passed.
- Added `runAtomicSignalOperation` in `web/signal-vault.js`: it restores or creates a working WASM device, executes one operation, then commits the resulting full snapshot before returning output. A failed operation or stale revision does not return ciphertext. The dedicated JS workflow passed for commit `47fcbb0b817164b9573667e26b324a1a73e3eb80` (run `52218626518`).
- Replaced the adapter's `InMemSignalProtocolStore` with custom serialized-record stores for identity/trust, sessions, EC prekeys, signed prekeys, Kyber prekeys, and Kyber base-key replay tracking. Added snapshot export/restore methods and exposed them to WASM.
- Added `refreshPreKeyBundle()` to rotate the published EC one-time prekey, signed EC prekey, and ML-KEM-1024 Kyber prekey, preserving a bounded overlap of older private records for in-flight bundle claims. Next key IDs are persisted in snapshot schema 3. Added a Rust test covering all three rotations across snapshot restore; this new test is **not yet CI-verified**.
- The first custom-store compile exposed two integration mistakes: the upstream crate's `Result` alias is private, and two call sites still referenced the old aggregate in-memory store. Both were corrected on the feature branch. The corrected WASM build and snapshot-restored protocol roundtrip are pending on the latest commit; do not treat the durable adapter as validated until they pass.
- The browser atomic-operation helper is not yet connected to the actual WordPress chat UI or PHP endpoints. It is a bridge primitive, not full app integration.
- Full bundle inventory/replenishment, identity fingerprint verification and change blocking, browser-to-browser acceptance tests, WordPress migration, and failure/reload tests remain incomplete.
- Do not route live chat traffic through this bridge or claim production Signal PQXDH is enabled until Rust CI, browser integration, two-browser tests, and migration checks pass.
