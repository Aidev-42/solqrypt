// The cooperative lock of the SDK-owned native integrity manifest (milestone M4.2.1b phase 2).
//
//   target/solqrypt-native-integrity.lock
//
// Every supported writer of sdk/typescript/native-integrity.json holds it while it works:
//
//   scripts/build-node-addon.mjs (scripts/native-publication.mjs)   for the whole build attempt
//   scripts/native-manifest.mjs generate --out <the SDK manifest>    while it writes the file
//
// so that a local build and a release-manifest generation can never replace each other's
// manifest. The lock is created with exclusive creation (`wx`) and removed by its holder. It is
// cooperative: it coordinates these scripts only. It does not stop another program, a hand edit or
// a writer that reaches the same file through another path (for example a symbolic link or a
// differently spelled path); those cases are caught, where they are caught at all, by the
// publication checks (no-overwrite hard links, rename-and-check invalidation, final verification).
//
// A lock left by a killed process must be removed by hand after checking that nothing is running.
// Its content (process id, purpose, start time) is read only for the refusal message, without
// blocking: the path is opened non-blocking where the platform supports it, must be a regular
// file on the opened descriptor, and at most MAX_LOCK_BYTES + 1 bytes are read.

import {
  closeSync,
  constants,
  fstatSync,
  mkdirSync,
  openSync,
  readSync,
  rmSync,
  writeSync,
} from 'node:fs';
import path from 'node:path';

export const INTEGRITY_LOCK_FILE = ['target', 'solqrypt-native-integrity.lock'];
export const MAX_LOCK_BYTES = 4096;

/** A refusal: another holder has the lock, or the lock cannot be created. Nothing was changed. */
export class LockRefusal extends Error {}

export const defaultLockFs = {
  closeSync,
  fstatSync,
  mkdirSync,
  openSync,
  readSync,
  rmSync,
  writeSync,
};

export function integrityLockPath(root, pathApi = path) {
  return pathApi.join(root, ...INTEGRITY_LOCK_FILE);
}

function defaultIsProcessAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error?.code === 'ESRCH' ? false : undefined;
  }
}

/**
 * Reads the existing lock for the refusal message, bounded and without blocking. Returns a
 * description; never throws.
 */
export function describeExistingLock({
  lockPath,
  fs = defaultLockFs,
  isProcessAlive = defaultIsProcessAlive,
}) {
  let descriptor;
  try {
    descriptor = fs.openSync(lockPath, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  } catch (error) {
    return error?.code === 'EISDIR'
      ? ' The lock path is not a regular file.'
      : ` Its content could not be read (${String(error?.code ?? error)}).`;
  }
  try {
    const stats = fs.fstatSync(descriptor);
    if (!stats.isFile()) {
      return ' The lock path is not a regular file; remove it by hand.';
    }
    if (stats.size > MAX_LOCK_BYTES) {
      return ' The lock file is larger than expected; inspect it and remove it by hand.';
    }
    const buffer = Buffer.alloc(MAX_LOCK_BYTES + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = fs.readSync(descriptor, buffer, length, buffer.length - length, length);
      if (count <= 0) {
        break;
      }
      length += count;
    }
    if (length > MAX_LOCK_BYTES) {
      return ' The lock file is larger than expected; inspect it and remove it by hand.';
    }
    const recorded = JSON.parse(buffer.subarray(0, length).toString('utf8'));
    if (!Number.isSafeInteger(recorded?.pid)) {
      return ' Its content could not be read.';
    }
    const alive = isProcessAlive(recorded.pid);
    return (
      ` It was created by process ${String(recorded.pid)}` +
      `${typeof recorded.purpose === 'string' ? ` (${recorded.purpose})` : ''}` +
      `${typeof recorded.started === 'string' ? ` at ${recorded.started}` : ''}` +
      `${alive === false ? ', which is no longer running' : ''}.`
    );
  } catch {
    return ' Its content could not be read.';
  } finally {
    fs.closeSync(descriptor);
  }
}

/**
 * Creates the lock exclusively and returns a function that removes it. Throws LockRefusal when it
 * exists (whatever kind of file it is) or cannot be created.
 */
export function acquireIntegrityLock({
  lockPath,
  purpose,
  fs = defaultLockFs,
  pid = process.pid,
  now = () => new Date(),
  isProcessAlive = defaultIsProcessAlive,
  pathApi = path,
}) {
  try {
    fs.mkdirSync(pathApi.dirname(lockPath), { recursive: true });
  } catch (error) {
    throw new LockRefusal(
      `cannot create the directory of the lock ${lockPath}: ${String(error?.code ?? error)}`,
    );
  }
  let descriptor;
  try {
    descriptor = fs.openSync(lockPath, 'wx');
  } catch (error) {
    if (error?.code !== 'EEXIST') {
      throw new LockRefusal(`cannot create the lock ${lockPath}: ${String(error?.code ?? error)}`, {
        cause: error,
      });
    }
    throw new LockRefusal(
      `Another native build or manifest generation holds the lock ${lockPath}.` +
        `${describeExistingLock({ lockPath, fs, isProcessAlive })} Two writers of the SDK ` +
        'integrity manifest must not run at the same time. If nothing is running, delete the ' +
        'lock file and try again. Nothing was changed.',
    );
  }
  try {
    const content = Buffer.from(
      `${JSON.stringify({ pid, purpose, started: now().toISOString() })}\n`,
      'utf8',
    );
    // Every byte is written; a short write is continued, an empty or inconsistent one refused
    // (review finding P2-F04).
    for (let written = 0; written < content.length;) {
      const count = fs.writeSync(descriptor, content, written, content.length - written);
      if (!Number.isSafeInteger(count) || count <= 0 || count > content.length - written) {
        throw new Error(`inconsistent write result (${String(count)})`);
      }
      written += count;
    }
  } catch (error) {
    fs.closeSync(descriptor);
    fs.rmSync(lockPath, { force: true });
    throw new LockRefusal(`cannot write the lock ${lockPath}: ${String(error?.code ?? error)}`);
  }
  fs.closeSync(descriptor);
  return () => fs.rmSync(lockPath, { force: true });
}
