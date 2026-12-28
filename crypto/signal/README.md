# Marin Chat Signal protocol bridge

This directory tracks the native cryptographic integration work. The current
browser client remains on the existing implementation until the bridge passes
the acceptance gates below. Merely adding this directory does **not** enable
PQXDH or change the encryption used by chats.

## Pinned upstream

The integration is pinned to Signal's `libsignal` commit
`8e12b1526f34313ca1d5a59dcea355e47caecde8` (AGPL-3.0-only). The pin is
recorded in [UPSTREAM.lock](UPSTREAM.lock).

At that revision, Signal's `rust/protocol/src/pqxdh.rs` contains the PQXDH
implementation (4 EC DH contributions plus ML-KEM-1024). The module is
declared public, but the `Pqxdh` handshake type, the `Handshake` trait,
handshake key container, and initiate/accept entry points are crate-private.
The public parameter structs alone are not a usable external API.

## Required bridge work

1. Maintain a small, reviewable fork/patch of the pinned protocol crate that
   exposes only the minimum audited PQXDH entry points. Do not expose raw
   secret material to JavaScript.
2. Add a WASM-facing opaque session API. Keep identity/private keys,
   prekeys, handshake secrets, ratchet state, and message keys inside Rust.
3. Bind each session to both verified device identities and the exact
   protocol/version suite. Reject missing signatures, reused one-time
   prekeys, malformed KEM ciphertexts, downgrade attempts, and unrecognized
   envelope versions.
4. Implement the full message ratchet and durable state transitions before
   replacing the current client. A one-shot PQXDH handshake is not a complete
   messaging protocol.
5. Add two-independent-browser interoperability tests, restart/persistence
   tests, replay/out-of-order tests, tampered-envelope tests, and downgrade
   tests. Verify state commits atomically before acknowledging a message.
6. Integrate with the WordPress per-device prekey directory only after the
   wire format, signature binding, one-time-prekey consumption, and device
   revocation semantics are tested.

## Safety gate

The current plugin must not display a “Post-Quantum Encrypted” status or
silently fall back to an older protocol on a PQXDH negotiation failure. Until
the acceptance gates pass, the existing protocol remains explicitly distinct
from this in-progress integration.
