# Signal WebAssembly adapter (experimental integration stage)

This crate is a Rust/WebAssembly adapter around the pinned Signal Rust protocol implementation. It creates a PQXDH-capable device bundle, initiates sessions, encrypts/decrypts messages, and currently has an in-process two-device roundtrip test.

**This is not wired into the WordPress chat path and is not production-ready.** Do not route live messages through it.

## Current implementation

- Signal upstream is pinned to the commit recorded in `../signal/UPSTREAM.lock`.
- The upstream protocol crate is built with its ML-KEM-1024 feature.
- Custom Rust storage adapters implement Signal's identity/trust, session, EC prekey, signed prekey, and Kyber prekey traits using Signal's canonical serialized records.
- The Kyber store persists replay markers for the (Kyber prekey, signed EC prekey, base key) combination.
- `SignalDevice::exportState()` serializes the complete private protocol snapshot; `SignalDevice::restoreState()` restores it after the browser vault has authenticated/decrypted it.
- `web/signal-vault.js` stores snapshots encrypted with AES-256-GCM in IndexedDB, uses a non-extractable browser CryptoKey, authenticates scope/schema/revision as AAD, and rejects stale writers with compare-and-swap.
- `runAtomicSignalOperation()` restores or creates a working device, executes one protocol operation, commits the new snapshot, and only then returns the operation output.
- `createSignalDeviceAdapter()` maps wasm-bindgen's `SignalDevice.create` and `restoreState` exports to the vault operation runner.

## Tests and validation

The JS vault workflow covers encrypted persistence across vault instances, account/device isolation, stale-writer rejection, failed-operation non-commit, and the WASM factory adapter. The upstream audit checks the pinned Signal source and feature selection.

The Rust workflow must still pass on the latest branch commit, including the added test that restores both devices from serialized snapshots between the first message and the reply. Until that result is green, the custom durable store must be treated as unvalidated.

## Remaining before production

1. Pass the Rust WASM build and snapshot-restored two-device PQXDH/ratchet test on the latest commit.
2. Connect the atomic runner to the actual WordPress chat frontend and transport; do not expose plaintext private snapshots outside the vault.
3. Add bundle inventory, prekey replenishment, one-time prekey consumption and idempotent publication lifecycle.
4. Add explicit identity fingerprint verification and block sending when a peer identity unexpectedly changes.
5. Run acceptance tests in two independent browser profiles, including reload/restart, concurrent tabs, out-of-order delivery, duplicates/replay, corrupted state, tampered bundles, failed decrypt atomicity, and downgrade rejection.
6. Define device loss/recovery, backup, account reset, and protocol migration behavior.
7. Review the complete application origin for XSS and other same-origin script risks.

The non-extractable CryptoKey protects against straightforward key export, not malicious same-origin JavaScript or XSS. IndexedDB encryption does not by itself protect against a compromised browser origin. No production security claim should be made until the complete application integration and security review pass.
