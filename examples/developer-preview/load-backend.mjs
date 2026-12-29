// Explicit runtime selection from the consumer's installed packages only.
import assert from 'node:assert/strict';
import process from 'node:process';
import { readFile, realpath } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath, URL } from 'node:url';

export async function assertInstalled(specifier, expectedPath) {
  const modules = await realpath(join(process.cwd(), 'node_modules'));
  assert.equal(modules, join(process.cwd(), 'node_modules'));
  const actual = await realpath(fileURLToPath(import.meta.resolve(specifier)));
  assert.equal(actual, join(modules, expectedPath));
}

export async function loadPreviewBackend(mode) {
  await assertInstalled('@solqrypt/sdk', '@solqrypt/sdk/dist/index.js');
  if (mode === 'native') {
    await assertInstalled('@solqrypt/sdk/node', '@solqrypt/sdk/dist/node.js');
    const { loadNodeBackend } = await import('@solqrypt/sdk/node');
    const backend = await loadNodeBackend();
    assert.equal(backend.runtime, 'node-native');
    const addon = join(
      process.cwd(),
      'node_modules/@solqrypt/sdk-native-linux-x64-gnu/solqrypt-node.node',
    );
    assert((process.report.getReport().sharedObjects ?? []).includes(addon));
    return backend;
  }
  assert.equal(mode, 'wasm', 'select native or wasm explicitly');
  await assertInstalled('@solqrypt/sdk/wasm', '@solqrypt/sdk/dist/wasm.js');
  await assertInstalled('@solqrypt/sdk/wasm/glue', '@solqrypt/sdk/wasm/solqrypt_wasm.js');
  await assertInstalled('@solqrypt/sdk/wasm/module', '@solqrypt/sdk/wasm/solqrypt_wasm_bg.wasm');
  const { loadWasmBackend } = await import('@solqrypt/sdk/wasm');
  const glue = await import('@solqrypt/sdk/wasm/glue');
  const wasm = await readFile(new URL(import.meta.resolve('@solqrypt/sdk/wasm/module')));
  const backend = await loadWasmBackend({ glue, wasm });
  assert.equal(backend.runtime, 'wasm');
  return backend;
}
