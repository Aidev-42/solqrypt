/**
 * Runs the conformance cases against the Node.js native addon through the public SDK.
 * Missing artifacts fail the suite; they never skip it.
 */
import { beforeAll, describe, expect, it } from 'vitest';

import type { Backend } from '../src/index.js';
import { loadNodeBackend } from '../src/node.js';
import type { RuntimeModule } from '../src/runtime-module.js';
import { conformanceCases, type ConformanceContext } from './conformance/cases.js';
import { loadAddon } from './helpers/native-node.js';
import { loadVectors } from './helpers/vectors.js';

describe('Node.js native backend', () => {
  let context: ConformanceContext;

  beforeAll(async () => {
    const backend: Backend = await loadNodeBackend();
    context = { backend, expectedRuntime: 'node-native', vectors: loadVectors() };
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

  it('the addon satisfies the low-level module shape the SDK relies on', () => {
    const module: RuntimeModule = loadAddon();
    expect(typeof module.generateKeyPair).toBe('function');
  });

  it('rejects a missing addon with RUNTIME_UNAVAILABLE', async () => {
    await expect(
      loadNodeBackend({ addonPath: '/nonexistent/solqrypt.node' }),
    ).rejects.toMatchObject({ code: 'RUNTIME_UNAVAILABLE' });
  });

  it('rejects a file that is not an addon with RUNTIME_UNAVAILABLE', async () => {
    const notAnAddon = new URL('../package.json', import.meta.url).pathname;
    await expect(loadNodeBackend({ addonPath: notAnAddon })).rejects.toMatchObject({
      code: 'RUNTIME_UNAVAILABLE',
    });
  });
});
