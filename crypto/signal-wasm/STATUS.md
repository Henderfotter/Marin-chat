# Status

- Signal upstream is pinned to `8e12b1526f34313ca1d5a59dcea355e47caecde8`, with the upstream audit workflow passing.
- The adapter has passed the WebAssembly build and two-device in-memory PQXDH plus bidirectional ratchet roundtrip on earlier commits (workflow runs `52218086705` and `52218096030`).
- Peer bundle routing validates device ID and registration-ID range before decoding the bundle.
- The encrypted IndexedDB vault uses non-extractable AES-256-GCM CryptoKeys, scope/schema/revision-bound AAD, and compare-and-swap commits. Existing vault persistence/isolation/stale-writer tests passed.
- Added `runAtomicSignalOperation` in `web/signal-vault.js`: it restores or creates a working WASM device, executes one operation, then commits the resulting full snapshot before returning output. A failed operation or stale revision does not return ciphertext. The dedicated JS workflow passed for commit `47fcbb0b817164b9573667e26b324a1a73e3eb80` (run `52218626518`).
- Replaced the adapter's `InMemSignalProtocolStore` with custom serialized-record stores for identity/trust, sessions, EC prekeys, signed prekeys, Kyber prekeys, and Kyber base-key replay tracking. Added snapshot export/restore methods and exposed them to WASM.
- **Rust compile/test for the new custom stores is pending** on the latest branch commits. Do not treat the durable adapter as validated until the WASM build and protocol roundtrip pass.
- The browser atomic-operation helper is not yet connected to the actual WordPress chat UI or PHP endpoints. It is a bridge primitive, not full app integration.
- Full bundle inventory/replenishment, identity fingerprint verification and change blocking, browser-to-browser acceptance tests, WordPress migration, and failure/reload tests remain incomplete.
- Do not route live chat traffic through this bridge or claim production Signal PQXDH is enabled until Rust CI, browser integration, two-browser tests, and migration checks pass.
