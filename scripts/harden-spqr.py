#!/usr/bin/env python3
"""Apply fail-closed SPQR hardening to the archived Marin Chat source."""
from pathlib import Path
import sys

roots = list(Path("source").glob("**/assets/spqr.js"))
e2ee_files = list(Path("source").glob("**/assets/e2ee.js"))
if len(roots) != 1 or len(e2ee_files) != 1:
    raise SystemExit(f"Expected one assets/spqr.js and assets/e2ee.js; got {len(roots)} and {len(e2ee_files)}")

spqr = roots[0]
s = spqr.read_text()
old = """/** null om WASM-filerna saknas eller inte klarar självtestet: då används bara pq1. */
export async function loadSpqr(base) {
  try {
    const lib = await import(/* webpackIgnore: true */ base + '/marin_spqr.js');
    await lib.default(base + '/marin_spqr_bg.wasm');
    const auth = crypto.getRandomValues(new Uint8Array(32));
    const s = lib.spqr_send(lib.spqr_init(auth, true));
    const r = lib.spqr_recv(lib.spqr_init(auth, false), s.msg);
    return b64(s.key) === b64(r.key) ? lib : null;
  } catch (_) { return null; }
}"""
new = """/**
 * SPQR is mandatory for this build. Never turn a loader/WASM/self-test failure
 * into a silent downgrade to ML-KEM-only mode.
 */
export async function loadSpqr(base) {
  const lib = await import(/* webpackIgnore: true */ base + '/marin_spqr.js');
  if (typeof lib.default !== 'function' || typeof lib.spqr_init !== 'function' ||
      typeof lib.spqr_send !== 'function' || typeof lib.spqr_recv !== 'function') {
    throw new Error('spqr_wasm_api_invalid');
  }
  await lib.default(base + '/marin_spqr_bg.wasm');
  // Multiple independent round trips catch broken initialization/state handling.
  for (let i = 0; i < 5; i++) {
    const auth = crypto.getRandomValues(new Uint8Array(32));
    const sender = lib.spqr_init(auth, true);
    const receiver = lib.spqr_init(auth, false);
    const sent = lib.spqr_send(sender);
    const received = lib.spqr_recv(receiver, sent.msg);
    if (b64(sent.key) !== b64(received.key)) throw new Error('spqr_self_test_failed');
    const next = lib.spqr_send(sent.state);
    const nextReceived = lib.spqr_recv(received.state, next.msg);
    if (b64(next.key) !== b64(nextReceived.key)) throw new Error('spqr_state_self_test_failed');
  }
  return lib;
}"""
if old not in s:
    raise SystemExit("SPQR loader block did not match expected source; refusing unsafe partial patch")
spqr.write_text(s.replace(old, new))

e2ee = e2ee_files[0]
s = e2ee.read_text()
old = "    spqr = await loadSpqr(base);"
new = """    // This release advertises SPQR protection. Initialization must fail closed
    // if the WASM module cannot load or pass its self-tests.
    spqr = await loadSpqr(base);
    if (!spqr) throw fail('spqr_required');"""
if old not in s:
    raise SystemExit("SPQR initialization line not found; refusing partial patch")
e2ee.write_text(s.replace(old, new, 1))
print(f"Patched {spqr} and {e2ee}")
