import { test } from "node:test";
import assert from "node:assert/strict";
import { indexedDB } from "fake-indexeddb";
import { webcrypto } from "node:crypto";
import { openSignalVault, runAtomicSignalOperation, createSignalDeviceAdapter } from "./signal-vault.js";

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


test("commits the complete Signal snapshot before returning operation output", async () => {
  const vault = await openSignalVault({ accountId: "atomic-user", deviceId: "browser-a", indexedDBImpl: indexedDB, cryptoImpl });
  const createDevice = async () => ({
    counter: 0,
    async send() { this.counter += 1; return "ciphertext"; },
    exportState() { return JSON.stringify({ counter: this.counter, ratchet: "advanced" }); }
  });
  const restoreDevice = (_name, _deviceId, json) => {
    const state = JSON.parse(json);
    return {
      counter: state.counter,
      async send() { this.counter += 1; return "ciphertext"; },
      exportState() { return JSON.stringify({ counter: this.counter, ratchet: "advanced" }); }
    };
  };

  const output = await runAtomicSignalOperation({
    vault, name: "local-user", deviceId: 1, createDevice, restoreDevice,
    operation: device => device.send()
  });
  assert.equal(output, "ciphertext");
  assert.deepEqual((await vault.read()).state, { counter: 1, ratchet: "advanced" });

  await runAtomicSignalOperation({
    vault, name: "local-user", deviceId: 1, createDevice, restoreDevice,
    operation: device => device.send()
  });
  assert.deepEqual((await vault.read()).state, { counter: 2, ratchet: "advanced" });
  vault.close();
});

test("does not commit or return output when a Signal operation fails", async () => {
  const vault = await openSignalVault({ accountId: "atomic-failure", deviceId: "browser-a", indexedDBImpl: indexedDB, cryptoImpl });
  const createDevice = async () => ({
    exportState() { return JSON.stringify({ counter: 0 }); }
  });
  await assert.rejects(() => runAtomicSignalOperation({
    vault, name: "local-user", deviceId: 1, createDevice,
    restoreDevice: () => { throw new Error("should not restore"); },
    operation: async () => { throw new Error("decrypt failed"); }
  }), /decrypt failed/);
  assert.deepEqual(await vault.read(), { revision: 0, state: null });
  vault.close();
});


test("adapts wasm-bindgen SignalDevice exports to the vault operation runner", async () => {
  class FakeSignalDevice {
    static async create(name, id) { return { name, id, exportState: () => "{}" }; }
    static restoreState(name, id, snapshot) { return { name, id, snapshot, exportState: () => "{}" }; }
  }
  const adapter = createSignalDeviceAdapter(FakeSignalDevice);
  assert.equal((await adapter.createDevice("alice", 7)).name, "alice");
  const restored = adapter.restoreDevice("bob", 9, "{}");
  assert.equal(restored.name, "bob");
  assert.equal(restored.id, 9);
  assert.equal(restored.snapshot, "{}");
  assert.equal(typeof restored.exportState, "function");
});
