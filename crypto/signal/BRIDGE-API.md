# Bridge API contract (implementation target)

The browser must receive opaque handles and ciphertexts only. It must never
receive private identity keys, signed-prekey private keys, one-time-prekey
private keys, KEM decapsulation keys, root keys, chain keys, or message keys.

## Required operations

- `create_identity()` — create and persist a device identity in the local
  protected store.
- `publish_prekey_bundle()` — create signed EC prekey, signed PQ KEM prekey,
  and a replenishable one-time EC prekey.
- `refresh_prekey_bundle()` — rotate the EC one-time prekey, signed EC prekey, and ML-KEM-1024 Kyber
  prekey after claims or according to their lifecycle; retain a bounded overlap
  for already-claimed bundles, commit the encrypted local snapshot, then publish
  the new public bundle.
- `verify_prekey_bundle(bundle, trusted_device_identity)` — validate
  signatures, identity binding, suite/version, expiry, and key encodings.
- `begin_session(peer_device, bundle)` — call Signal's public
  `initiate_session` with the peer's authenticated pre-key bundle; return
  only the serialized initial pre-key message and opaque local state.
- `accept_session(initial_message)` — call Signal's public pre-key decrypt
  path using local private prekeys; consume the one-time prekey exactly once.
- `encrypt(session_handle, plaintext, associated_data)` — ratchet and return
  authenticated ciphertext plus a state version.
- `decrypt(session_handle, envelope, associated_data)` — authenticate,
  reject replay/downgrade, ratchet, and return plaintext only after the new
  state is durably committed.
- `export_encrypted_state()` / `restore_encrypted_state()` — versioned,
  authenticated local backup; never export plaintext key material.

## Non-negotiable invariants

- Session identity is a pair of device IDs, not a WordPress user ID alone.
- Each browser/device pair has an independent session and ratchet state.
- The server is an untrusted mailbox and key directory, not a source of
  authoritative plaintext or trusted key state.
- No downgrade from PQXDH to legacy sessions without an explicit,
  authenticated, user-visible migration decision.
- A failed authentication must not advance or partially persist ratchet state.
- Burn-on-read and message deletion are application-layer lifecycle controls;
  they do not replace cryptographic erasure or protect screenshots/compromised
  endpoints.
