/**
 * Cross-runtime interoperability between the Node.js native addon and the
 * WebAssembly module hosted by Node.js, in both directions. The browser counterpart
 * is part of `npm run test:browser`.
 */
import { beforeAll, describe, it } from 'vitest';

import type { Backend } from '../src/index.js';
import { loadNodeBackend } from '../src/node.js';
import { loadWasmBackend } from '../src/wasm.js';
import { consumeBundle, produceBundle } from './conformance/interop.js';
import { loadWasmArtifacts } from './helpers/wasm-node.js';

describe('interoperability: native addon and WebAssembly', () => {
  let native: Backend;
  let wasm: Backend;

  beforeAll(async () => {
    native = await loadNodeBackend();
    const { glue, bytes } = await loadWasmArtifacts();
    wasm = await loadWasmBackend({ glue, wasm: bytes });
  });

  it('WebAssembly consumes what the native addon produced', async () => {
    await consumeBundle(wasm, await produceBundle(native));
  }, 120_000);

  it('the native addon consumes what WebAssembly produced', async () => {
    await consumeBundle(native, await produceBundle(wasm));
  }, 120_000);

  it('each runtime consumes its own bundle', async () => {
    await consumeBundle(native, await produceBundle(native));
    await consumeBundle(wasm, await produceBundle(wasm));
  }, 120_000);
});
