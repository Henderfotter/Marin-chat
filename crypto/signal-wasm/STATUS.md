# Status

- Signal upstream pinned to `8e12b1526f34313ca1d5a59dcea355e47caecde8`.
- The WASM adapter calls Signal's PQXDH/session and ratchet APIs and has a passing two-device roundtrip test in the latest verified CI run before the latest metadata-validation commit.
- Latest change adds peer-device-ID binding and registration-ID range validation, plus a regression test for mismatched device routing. CI for this change is pending verification.
- The adapter still uses `InMemSignalProtocolStore`; all identity, prekey, and ratchet state is lost when the WASM instance is recreated.
- `DURABLE-STORAGE-DESIGN.md` documents the pinned storage traits, encrypted IndexedDB boundary, atomic snapshot strategy, replay handling, and acceptance gates. This is a design specification, not an implemented persistent store.
- Public bundle export is still a minimal prototype. Full key inventory, expiry/replenishment, authenticated identity verification, and browser integration remain incomplete.
- The bridge is not wired into the WordPress plugin and must not receive live chat traffic.
- Do not claim production Signal PQXDH is enabled until durable storage, full bundle verification, two-browser acceptance tests, and migration checks pass.
