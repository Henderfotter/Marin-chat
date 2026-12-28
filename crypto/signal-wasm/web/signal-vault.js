// Encrypted browser vault for serialized Signal protocol state.
// CryptoKey objects are stored as non-extractable structured-clone values in IndexedDB.
// This module deliberately does not expose plaintext persistence or a server fallback.

const DB_NAME = "marin-signal-vault";
const DB_VERSION = 1;
const KEY_STORE = "wrapping-keys";
const STATE_STORE = "protocol-state";
const SCHEMA_VERSION = 1;

function requireScope(accountId, deviceId) {
  if (typeof accountId !== "string" || !accountId.trim()) throw new TypeError("accountId is required");
  if (typeof deviceId !== "string" || !deviceId.trim()) throw new TypeError("deviceId is required");
  return accountId.trim() + ":" + deviceId.trim();
}

function requestResult(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("IndexedDB request failed"));
  });
}

function transactionDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error || new Error("IndexedDB transaction aborted"));
    tx.onerror = () => reject(tx.error || new Error("IndexedDB transaction failed"));
  });
}

function openDatabase(indexedDBImpl = globalThis.indexedDB) {
  if (!indexedDBImpl) throw new Error("IndexedDB is unavailable in this browser");
  return new Promise((resolve, reject) => {
    const request = indexedDBImpl.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(KEY_STORE)) db.createObjectStore(KEY_STORE);
      if (!db.objectStoreNames.contains(STATE_STORE)) db.createObjectStore(STATE_STORE);
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("Could not open Signal vault"));
    request.onblocked = () => reject(new Error("Signal vault upgrade is blocked by another tab"));
  });
}

function aadFor(scope, revision) {
  return new TextEncoder().encode([DB_NAME, SCHEMA_VERSION, scope, revision].join("|"));
}

async function getOrCreateKey(db, scope, cryptoImpl = globalThis.crypto) {
  if (!cryptoImpl?.subtle) throw new Error("WebCrypto is unavailable; refusing plaintext storage");
  const readTx = db.transaction(KEY_STORE, "readonly");
  const readDone = transactionDone(readTx);
  const existing = await requestResult(readTx.objectStore(KEY_STORE).get(scope));
  await readDone;
  if (existing) {
    if (existing.type !== "secret" || existing.algorithm?.name !== "AES-GCM" || existing.extractable !== false) {
      throw new Error("Stored vault key is invalid; refusing to replace it automatically");
    }
    return existing;
  }

  const generated = await cryptoImpl.subtle.generateKey(
    { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
  );
  // Recheck inside a write transaction to avoid two first-open tabs overwriting keys.
  const tx = db.transaction(KEY_STORE, "readwrite");
  const done = transactionDone(tx);
  const store = tx.objectStore(KEY_STORE);
  const current = await requestResult(store.get(scope));
  if (!current) store.add(generated, scope);
  await done;
  if (current) return current;
  return generated;
}

export async function openSignalVault({ accountId, deviceId, indexedDBImpl, cryptoImpl } = {}) {
  const scope = requireScope(accountId, deviceId);
  const db = await openDatabase(indexedDBImpl);
  const cryptoApi = cryptoImpl || globalThis.crypto;
  const key = await getOrCreateKey(db, scope, cryptoApi);
  let closed = false;

  async function read() {
    if (closed) throw new Error("Signal vault is closed");
    const tx = db.transaction(STATE_STORE, "readonly");
    const done = transactionDone(tx);
    const row = await requestResult(tx.objectStore(STATE_STORE).get(scope));
    await done;
    if (!row) return { revision: 0, state: null };
    if (row.schema !== SCHEMA_VERSION || !Number.isSafeInteger(row.revision) || row.revision < 1) {
      throw new Error("Unsupported or corrupt Signal vault record");
    }
    try {
      const plaintext = await cryptoApi.subtle.decrypt(
        { name: "AES-GCM", iv: row.iv, additionalData: aadFor(scope, row.revision), tagLength: 128 },
        key,
        row.ciphertext
      );
      return { revision: row.revision, state: JSON.parse(new TextDecoder().decode(plaintext)) };
    } catch (_) {
      throw new Error("Signal vault authentication failed; state was not changed");
    }
  }

  async function commit(expectedRevision, state) {
    if (closed) throw new Error("Signal vault is closed");
    if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0) throw new TypeError("Invalid expected revision");
    const nextRevision = expectedRevision + 1;
    const iv = cryptoApi.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(JSON.stringify(state));
    const ciphertext = await cryptoApi.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aadFor(scope, nextRevision), tagLength: 128 },
      key,
      encoded
    );
    const tx = db.transaction(STATE_STORE, "readwrite");
    const done = transactionDone(tx);
    const store = tx.objectStore(STATE_STORE);
    const current = await requestResult(store.get(scope));
    const actualRevision = current?.revision || 0;
    if (actualRevision !== expectedRevision) {
      tx.abort();
      try { await done; } catch (_) {}
      throw new Error("Signal vault revision conflict; reload state before retrying");
    }
    store.put({ schema: SCHEMA_VERSION, revision: nextRevision, iv, ciphertext }, scope);
    await done;
    return nextRevision;
  }

  return Object.freeze({
    read,
    commit,
    close() { if (!closed) { closed = true; db.close(); } }
  });
}


/**
 * Execute one Signal operation against a private working device and commit its
 * complete resulting snapshot before returning any result/ciphertext.
 *
 * createDevice(name, deviceId) and restoreDevice(name, deviceId, snapshotJson)
 * are the wasm-bindgen factory/static restore exports. The callback receives
 * the device and must perform exactly one protocol operation. A failed operation
 * or failed CAS commit never returns a message to the caller.
 */
export async function runAtomicSignalOperation({
  vault,
  name,
  deviceId,
  createDevice,
  restoreDevice,
  operation
} = {}) {
  if (!vault || typeof vault.read !== "function" || typeof vault.commit !== "function") {
    throw new TypeError("An open Signal vault is required");
  }
  if (typeof createDevice !== "function" || typeof restoreDevice !== "function") {
    throw new TypeError("Signal WASM create/restore functions are required");
  }
  if (typeof operation !== "function") throw new TypeError("A Signal operation callback is required");

  const current = await vault.read();
  const device = current.state === null
    ? await createDevice(name, deviceId)
    : restoreDevice(name, deviceId, JSON.stringify(current.state));

  const result = await operation(device);
  const snapshotJson = device.exportState();
  if (typeof snapshotJson !== "string") throw new Error("Signal WASM returned an invalid state snapshot");
  const snapshot = JSON.parse(snapshotJson);

  // Commit the advanced ratchet and consumed prekeys atomically. Do not expose
  // the operation result (especially ciphertext) until durable storage succeeds.
  await vault.commit(current.revision, snapshot);
  return result;
}


/**
 * Adapt wasm-bindgen's exported SignalDevice class to runAtomicSignalOperation.
 * The module is expected to be initialized before creating this adapter.
 */
export function createSignalDeviceAdapter(SignalDevice) {
  if (!SignalDevice || typeof SignalDevice.create !== "function" ||
      typeof SignalDevice.restoreState !== "function") {
    throw new TypeError("Initialized SignalDevice WASM exports are required");
  }
  return Object.freeze({
    createDevice: (name, deviceId) => SignalDevice.create(name, deviceId),
    restoreDevice: (name, deviceId, snapshotJson) =>
      SignalDevice.restoreState(name, deviceId, snapshotJson)
  });
}
