import type { NativeAddon } from '../../src/native/node-addon.js';
import { createNodeEnvironment } from '../../src/native/node-environment.js';
import { loadVerifiedNativeModule } from '../../src/native/verified-load.js';

/**
 * Loads the native addon through the SDK integrity checks.
 * Both local and release manifests are supported.
 * Missing or invalid artifacts fail the suite without skipping tests.
 */
export function loadAddon(): NativeAddon {
  const entrypoint = new URL('../../src/node.ts', import.meta.url);
  return loadVerifiedNativeModule(createNodeEnvironment(entrypoint.href), undefined) as NativeAddon;
}

/** Splits a native error message of the form `CODE: description`. */
export function nativeErrorCode(error: unknown): string | undefined {
  if (!(error instanceof Error)) {
    return undefined;
  }
  return /^([A-Z][A-Z0-9_]*): /.exec(error.message)?.[1];
}
