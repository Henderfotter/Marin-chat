# Durable Signal storage design

## Scope

This document records the storage contract found in the pinned libsignal revision `8e12b1526f34313ca1d5a59dcea355e47caecde8`. The current WASM adapter still uses `InMemSignalProtocolStore`; this design is not an implementation claim and must not be treated as production-ready.

## Required state

The pinned `storage::traits` module requires durable implementations for:

- `IdentityKeyStore`: local identity key pair, stable registration ID, trusted peer identities, and received-identity bookkeeping.
- `SessionStore`: one `SessionRecord` per remote `ProtocolAddress` (which includes a device ID).
- `PreKeyStore`: one-time EC prekeys, including removal after successful consumption.
- `SignedPreKeyStore`: signed EC prekeys.
- `KyberPreKeyStore`: signed ML-KEM prekeys and replay tracking for `(KyberPreKeyId, SignedPreKeyId, base_key)`.
- `SenderKeyStore`: sender-key records keyed by sender address and distribution UUID if group messaging is enabled.

The trait methods are asynchronous and mutate store state. The in-memory reference implementation is explicitly unsuitable for persistence: all maps are lost when the WASM instance is recreated.

## Browser storage boundary

1. Use IndexedDB as the durable local database, partitioned by the authenticated WordPress account and stable device ID. Never key a session only by WordPress user ID; each browser/device needs its own Signal identity and sessions.
2. Encrypt every serialized private record and the complete protocol-state snapshot before writing to IndexedDB. Use a non-exportable WebCrypto wrapping key where supported, with a documented recovery policy. Do not store a passphrase, wrapping key bytes, or plaintext private records in localStorage, sessionStorage, plugin options, or WordPress tables.
3. Treat the server as an untrusted mailbox and public-key directory. The server may receive public identity/prekey bundles and encrypted message envelopes only.
4. Use a versioned schema and authenticated encryption with record type, account/device scope, schema version, and record key bound as associated data. Reject scope/version mismatches; never silently fall back to plaintext or the legacy cipher.
5. Commit a protocol operation as a unit. A safe first implementation should clone/load a complete working state, perform the Signal operation against that isolated state, serialize and encrypt the resulting state, then atomically replace the IndexedDB snapshot in one read-write transaction. Do not persist partially advanced ratchets when an operation fails.
6. Serialize concurrent operations per device/session. A stale tab must not overwrite a newer ratchet snapshot; use a monotonically increasing revision and compare it inside the IndexedDB transaction. On conflict, reload and retry only from a clean state.
7. Keep one-time-prekey consumption and Kyber replay markers in the same atomic commit as the successful decrypt. Replenishment and publication must be idempotent and must never reuse a consumed one-time key.

## Bundle validation and publication

A public bundle must be bound to the peer's expected service ID and device ID. Validate the registration ID, device ID, key encodings, signatures, protocol version, key IDs, and expiry before installing it. The receiver must verify identity continuity against a previously trusted fingerprint; first-use trust must be explicit in the UI, and changed identities must block sending until the user verifies the change.

The current adapter has a separate caller-supplied peer device ID and a device ID inside the bundle. The bridge now rejects a mismatch between those values and rejects registration IDs outside `1..=16380`. This is a routing consistency check, not a substitute for identity verification or complete bundle validation.

## Acceptance gates

- Reload and browser restart preserve identity, registration ID, sessions, prekeys, trust records, and replay markers.
- Two independent browser profiles can establish a session, exchange messages in both directions, reload, and continue the same ratchet.
- Tests cover concurrent tabs, out-of-order delivery, duplicate/replayed prekey messages, consumed one-time keys, corrupted ciphertext, altered bundle fields/signatures, identity replacement, and downgrade attempts.
- A failed decrypt leaves the durable snapshot byte-for-byte unchanged.
- No production chat path switches to this bridge until the above gates and WordPress integration tests pass.
