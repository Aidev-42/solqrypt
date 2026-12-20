/**
 * The Node.js environment of the verified native loader (milestone M4.2.1b phase 3). Internal,
 * not part of the public API; imported only by `node.ts`.
 *
 * It supplies the real file-system operations (read-only, non-blocking opens; 64-bit metadata;
 * realpath; directory listing without following links), SHA-256, package resolution from the SDK,
 * and the D4/L2 loader `createRequire(<SDK module>)(<canonical path>)`, which the verified loader
 * calls only after every check passed.
 */

import { createHash } from 'node:crypto';
import {
  closeSync,
  constants,
  existsSync,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  readdirSync,
  realpathSync,
  statSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { detectLinuxLibc, type LinuxLibc } from './resolve.js';
import type { VerifiedLoadEnvironment } from './verified-load.js';
import type { DirectoryEntry } from './windows-directory.js';

function currentLinuxLibc(): LinuxLibc {
  try {
    return detectLinuxLibc(process.report.getReport());
  } catch {
    return 'unknown';
  }
}

function kindOf(entry: {
  isFile(): boolean;
  isDirectory(): boolean;
  isSymbolicLink(): boolean;
}): DirectoryEntry['kind'] {
  if (entry.isSymbolicLink()) {
    return 'symlink';
  }
  if (entry.isFile()) {
    return 'file';
  }
  return entry.isDirectory() ? 'directory' : 'other';
}

/**
 * The real environment of the verified loader (`verified-load.ts`). Built per call by
 * `loadNodeBackend()`; nothing is cached. `moduleUrl` is the URL of the SDK module that loads:
 * the SDK's package.json is searched from its directory, and `createRequire` is bound to it.
 */
export function createNodeEnvironment(moduleUrl: string): VerifiedLoadEnvironment {
  return {
    host: {
      platform: process.platform,
      arch: process.arch,
      libc: process.platform === 'linux' ? currentLinuxLibc() : 'unknown',
    },
    moduleDirectory: dirname(fileURLToPath(moduleUrl)),
    fs: {
      // O_NONBLOCK, where the platform has it, keeps a FIFO from blocking the open; Windows has
      // no FIFOs in the file system and no O_NONBLOCK.
      open: (path) =>
        openSync(
          path,
          constants.O_RDONLY | ((constants as { O_NONBLOCK?: number }).O_NONBLOCK ?? 0),
        ),
      fstat: (descriptor) => fstatSync(descriptor, { bigint: true }),
      read: (descriptor, buffer, offset, length, position) =>
        readSync(descriptor, buffer, offset, length, position),
      close: (descriptor) => {
        closeSync(descriptor);
      },
      stat: (path) => statSync(path, { bigint: true }),
      realpath: (path) => realpathSync.native(path),
      readdir: (directory) =>
        readdirSync(directory, { withFileTypes: true }).map((entry) => ({
          name: entry.name,
          kind: kindOf(entry),
        })),
      exists: (path) => existsSync(path),
      entryKind: (path) => {
        try {
          return kindOf(lstatSync(path));
        } catch (error) {
          const code = (error as { code?: unknown }).code;
          if (code === 'ENOENT' || code === 'ENOTDIR') {
            return 'missing';
          }
          throw error;
        }
      },
    },
    path: { resolve, join, dirname },
    createSha256: () => {
      const hash = createHash('sha256');
      return {
        update: (bytes) => {
          hash.update(bytes);
        },
        digest: () => hash.digest('hex'),
      };
    },
    packageSearchPaths: (packageName) => createRequire(moduleUrl).resolve.paths(packageName) ?? [],
    resolvePackageJson(packageName) {
      // Called by verified-load.ts only after the package's location was inspected: Node.js's
      // resolver reads package.json with an ordinary blocking read (a FIFO there blocks it,
      // measured with Node.js 22 and 24).
      try {
        return createRequire(moduleUrl).resolve(`${packageName}/package.json`);
      } catch (error) {
        if ((error as { code?: unknown }).code === 'MODULE_NOT_FOUND') {
          return undefined;
        }
        throw error;
      }
    },
    // D4/L2: the existing loader, called only after every check passed, with the canonical path.
    load: (canonicalPath) => createRequire(moduleUrl)(canonicalPath) as unknown,
  };
}
