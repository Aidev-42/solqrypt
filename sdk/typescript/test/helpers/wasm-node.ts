import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import type { WasmGlue } from '../../src/wasm.js';

const DIRECTORY = new URL('../../wasm/', import.meta.url);

/**
 * Loads the generated WebAssembly glue and module bytes for use under Node.js.
 *
 * The glue is imported through a computed specifier so that type checking does not
 * depend on generated files. A missing build fails loudly instead of skipping.
 */
export async function loadWasmArtifacts(
  options: { readonly freshInstance?: boolean } = {},
): Promise<{ glue: WasmGlue; bytes: Uint8Array }> {
  const gluePath = fileURLToPath(new URL('solqrypt_wasm.js', DIRECTORY));
  const wasmPath = fileURLToPath(new URL('solqrypt_wasm_bg.wasm', DIRECTORY));

  if (!existsSync(gluePath) || !existsSync(wasmPath)) {
    throw new Error(
      'The WebAssembly module is not built. Run `npm run build:wasm` first. ' +
        'These tests do not skip: a missing module is a failure, not a pass.',
    );
  }

  // The glue keeps its instance in module state and ignores a second initialisation.
  // A query string makes the module loader evaluate a separate copy.
  const suffix = options.freshInstance === true ? `?instance=${String(Date.now())}` : '';
  const specifier = new URL('solqrypt_wasm.js', DIRECTORY).href + suffix;
  const glue = (await import(/* @vite-ignore */ specifier)) as WasmGlue;
  return { glue, bytes: readFileSync(wasmPath) };
}
