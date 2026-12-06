/**
 * Node.js backend: the Rust implementation compiled as a native addon.
 *
 * ```ts
 * import { loadNodeBackend } from '@solqrypt/sdk/node';
 * const backend = await loadNodeBackend();
 * ```
 *
 * The addon is built with `npm run build:node`. This is the only module of the SDK
 * that imports Node.js built-ins.
 *
 * @packageDocumentation
 */

import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

import type { Backend } from './backend.js';
import { SolQryptError } from './errors.js';
import { createRuntimeBackend } from './runtime-backend.js';
import type { RuntimeModule } from './runtime-module.js';

export interface NodeBackendOptions {
  /**
   * Path of the compiled addon (`.node` file). Defaults to the file built by
   * `npm run build:node` for the current platform and architecture.
   */
  readonly addonPath?: string;
}

function defaultAddonPath(): string {
  return fileURLToPath(
    new URL(`../native/solqrypt-node.${process.platform}-${process.arch}.node`, import.meta.url),
  );
}

/**
 * Loads the native addon and returns a {@link Backend} that runs on it.
 *
 * @throws SolQryptError `RUNTIME_UNAVAILABLE` if the addon is missing or cannot be loaded.
 */
export function loadNodeBackend(options: NodeBackendOptions = {}): Promise<Backend> {
  const addonPath = options.addonPath ?? defaultAddonPath();

  try {
    if (!existsSync(addonPath)) {
      throw new SolQryptError(
        'RUNTIME_UNAVAILABLE',
        `the native addon was not found at ${addonPath}; build it with \`npm run build:node\``,
      );
    }

    const addon = createRequire(import.meta.url)(addonPath) as RuntimeModule;
    return Promise.resolve(createRuntimeBackend(addon, 'node-native'));
  } catch (error) {
    if (error instanceof SolQryptError) {
      return Promise.reject(error);
    }
    return Promise.reject(
      new SolQryptError('RUNTIME_UNAVAILABLE', 'the native addon could not be loaded'),
    );
  }
}
