/**
 * Runs the conformance cases against the WebAssembly module, hosted by Node.js.
 *
 * This proves that the module behaves like the native addon. It is NOT a browser
 * test: the browser run is `npm run test:browser`, which loads the same module into
 * a real Chrome.
 */
import { beforeAll, describe, expect, it } from 'vitest';

import { loadWasmBackend } from '../src/wasm.js';
import { conformanceCases, type ConformanceContext } from './conformance/cases.js';
import { loadVectors } from './helpers/vectors.js';
import { loadWasmArtifacts } from './helpers/wasm-node.js';

describe('WebAssembly backend (hosted by Node.js)', () => {
  let context: ConformanceContext;

  beforeAll(async () => {
    const { glue, bytes } = await loadWasmArtifacts();
    const backend = await loadWasmBackend({ glue, wasm: bytes });
    context = { backend, expectedRuntime: 'wasm', vectors: loadVectors() };
  });

  for (const testCase of conformanceCases) {
    it(
      testCase.name,
      async () => {
        await testCase.run(context);
      },
      120_000,
    );
  }

  it('rejects bytes that are not a WebAssembly module with RUNTIME_UNAVAILABLE', async () => {
    const { glue } = await loadWasmArtifacts({ freshInstance: true });
    await expect(
      loadWasmBackend({ glue, wasm: new Uint8Array([1, 2, 3, 4]) }),
    ).rejects.toMatchObject({ code: 'RUNTIME_UNAVAILABLE' });
  });
});
