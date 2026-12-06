import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

import type { NativeAddon } from '../../src/native/node-addon.js';

const ADDON_PATH = new URL(
  `../../native/solqrypt-node.${process.platform}-${process.arch}.node`,
  import.meta.url,
);

/**
 * Loads the compiled addon. A missing addon fails the suite loudly instead of
 * skipping it: a skipped native test must never be mistaken for a passing one.
 */
export function loadAddon(): NativeAddon {
  if (!existsSync(fileURLToPath(ADDON_PATH))) {
    throw new Error(
      'The Node.js native addon is not built. Run `npm run build:node` first. ' +
        'These tests do not skip: a missing addon is a failure, not a pass.',
    );
  }
  return createRequire(import.meta.url)(fileURLToPath(ADDON_PATH)) as NativeAddon;
}

/** Splits a native error message of the form `CODE: description`. */
export function nativeErrorCode(error: unknown): string | undefined {
  if (!(error instanceof Error)) {
    return undefined;
  }
  return /^([A-Z][A-Z0-9_]*): /.exec(error.message)?.[1];
}
