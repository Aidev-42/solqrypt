/**
 * Node.js backend: the Rust implementation compiled as a native addon.
 *
 * ```ts
 * import { loadNodeBackend } from '@solqrypt/sdk/node';
 * const backend = await loadNodeBackend();
 * ```
 *
 * The addon is looked up in this order:
 *
 * 1. `options.addonPath`, when given (no other location is tried; a relative path is
 *    resolved against `process.cwd()`);
 * 2. the installed platform package for this platform (for example
 *    `@solqrypt/sdk-native-linux-x64-gnu`);
 * 3. only when no platform package is installed and the SDK carries a `local` integrity manifest:
 *    the development build made by `npm run build:node` in this repository.
 *
 * Integrity (milestone M4.2.1b phase 3): whatever its source, the addon is loaded only if its size
 * and SHA-256 equal the entry for this host in the SDK's own `native-integrity.json`, the only
 * trusted source of digests. The file is read once through a non-blocking, bounded, type-checked
 * descriptor; on Windows its directory must not contain DLLs (and a platform package or the
 * development directory nothing unexpected). The check runs on every call. After loading, the
 * addon must report exactly the version of this SDK (`nativeVersion()`). Every failure rejects
 * with `RUNTIME_UNAVAILABLE`; nothing falls back to another source or to WebAssembly, and no
 * option or environment variable skips a check. See `native/verified-load.ts`.
 *
 * Limitations, stated without qualification: verification and loading are separate operations
 * on a path, so a file replaced in between can still be loaded (no atomic loading is claimed);
 * Node.js caches a loaded addon by path and the dynamic loader keeps it mapped, so the code that
 * runs is the code first loaded under that path in the process; code already running in the
 * process, and the SDK package itself, are trusted; on Windows, dependencies resolved outside the
 * addon's directory (DLL redirection, SxS, Known DLLs, the system and PATH folders) are not
 * covered, and on Linux the dynamic loader's configuration is host configuration. Node.js's own
 * module resolution reads package.json files of installed packages itself; those reads are not
 * bounded by the SDK.
 *
 * This module and the internal `native/node-environment.ts`, which only this module imports, are
 * the only modules of the SDK that import Node.js built-ins.
 *
 * @packageDocumentation
 */

import type { Backend } from './backend.js';
import { SolQryptError } from './errors.js';
import { createNodeEnvironment } from './native/node-environment.js';
import { NativeLoadFailure, loadVerifiedNativeModule } from './native/verified-load.js';
import { createRuntimeBackend } from './runtime-backend.js';
import type { RuntimeModule } from './runtime-module.js';

export interface NodeBackendOptions {
  /**
   * Path of the compiled addon (`.node` file). When given, it is the only location tried. A
   * relative path is resolved against the current working directory of the process. The file is
   * loaded only if the SDK's integrity manifest pins it for this host.
   * Otherwise the installed platform package is used, or, only when none is installed and the SDK
   * has a `local` manifest, the file built by `npm run build:node` for this platform.
   */
  readonly addonPath?: string;
}

/**
 * Loads the native addon, after verifying it against the SDK's integrity manifest, and returns a
 * {@link Backend} that runs on it.
 *
 * @throws SolQryptError `RUNTIME_UNAVAILABLE` if the manifest, the host, the source, the file or
 * its directory fails a check, if the addon cannot be loaded, or if it does not report the version
 * of this SDK.
 */
export function loadNodeBackend(options: NodeBackendOptions = {}): Promise<Backend> {
  try {
    const addon = loadVerifiedNativeModule(
      createNodeEnvironment(import.meta.url),
      options.addonPath,
    );
    return Promise.resolve(createRuntimeBackend(addon as RuntimeModule, 'node-native'));
  } catch (error) {
    if (error instanceof NativeLoadFailure) {
      return Promise.reject(new SolQryptError('RUNTIME_UNAVAILABLE', error.message));
    }
    if (error instanceof SolQryptError) {
      return Promise.reject(error);
    }
    return Promise.reject(
      new SolQryptError('RUNTIME_UNAVAILABLE', 'the native addon could not be loaded'),
    );
  }
}
