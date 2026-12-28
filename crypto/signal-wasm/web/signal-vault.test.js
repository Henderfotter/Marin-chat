import { test } from "node:test";
import assert from "node:assert/strict";
import { indexedDB } from "fake-indexeddb";
import { webcrypto } from "node:crypto";
import { openSignalVault } from "./signal-vault.js";

const cryptoImpl = {
  subtle: webcrypto.subtle,
  getRandomValues: webcrypto.getRandomValues.bind(webcrypto)
};

test("persists encrypted protocol snapshots across vault instances", async () => {
  const a = await openSignalVault({ accountId: "user-1", deviceId: "browser-a", indexedDBImpl: indexedDB, cryptoImpl });
  const initial = await a.read();
  assert.equal(initial.revision, 0);
  const revision = await a.commit(0, { identity: "private-test-material", sessions: { peer: [1, 2, 3] } });
  assert.equal(revision, 1);
  a.close();

  const b = await openSignalVault({ accountId: "user-1", deviceId: "browser-a", indexedDBImpl: indexedDB, cryptoImpl });
  const restored = await b.read();
  assert.equal(restored.revision, 1);
  assert.deepEqual(restored.state, { identity: "private-test-material", sessions: { peer: [1, 2, 3] } });
  b.close();
});

test("rejects stale writers instead of overwriting newer ratchet state", async () => {
  const a = await openSignalVault({ accountId: "user-2", deviceId: "browser-a", indexedDBImpl: indexedDB, cryptoImpl });
  const b = await openSignalVault({ accountId: "user-2", deviceId: "browser-a", indexedDBImpl: indexedDB, cryptoImpl });
  await a.commit(0, { counter: 1 });
  await assert.rejects(() => b.commit(0, { counter: 99 }), /revision conflict/);
  assert.deepEqual((await a.read()).state, { counter: 1 });
  a.close(); b.close();
});

test("isolates accounts and device identities", async () => {
  const a = await openSignalVault({ accountId: "user-3", deviceId: "browser-a", indexedDBImpl: indexedDB, cryptoImpl });
  const b = await openSignalVault({ accountId: "user-3", deviceId: "browser-b", indexedDBImpl: indexedDB, cryptoImpl });
  await a.commit(0, { counter: 5 });
  assert.deepEqual(await b.read(), { revision: 0, state: null });
  a.close(); b.close();
});
