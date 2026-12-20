#!/usr/bin/env node
// Generates and checks the native integrity manifest (schema 1) of the SDK:
//
//   node scripts/native-manifest.mjs generate --channel <release|local> --target <id>=<file> ...
//                                             [--out <file>]
//   node scripts/native-manifest.mjs check --manifest <file> --channel <release|local>
//                                          --target <id>=<file> ...
//
// The manifest pins, for the exact version in sdk/typescript/package.json, the size and SHA-256
// digest of the native addon allowed for each target. Digests are always computed from the
// artifact files named on the command line. The script never reads an existing manifest as an
// input for a new one (it has no update or merge mode); `check` only compares a manifest with the
// one the given files produce, byte for byte.
//
// Channels:
//   release  exactly every supported target (linux-x64-gnu and win32-x64-msvc), for the files
//            that are packaged into the platform packages;
//   local    exactly one target, for a developer's own build. A local manifest is never a
//            release manifest: `check --channel release` refuses it.
//
// Output is the canonical form that the SDK validator (sdk/typescript/src/native/integrity.ts)
// accepts: fixed key order, entries sorted by id, two-space indentation, LF line endings, one
// final newline, no timestamps, paths, user or host names. `generate` writes to standard output,
// or with --out to a new file (an existing file is never overwritten).
//
// Exit status: 0 success, 1 invalid input or mismatching manifest, 2 usage error.
//
// Input files are read through one opened descriptor each, with bounded reads, a file-type check
// on the descriptor, and metadata compared before and after reading; artifacts are read twice and
// both digests must match (see readStableRegularFile). This detects many concurrent changes but
// not all of them, and it is not atomic: the artifacts must be stable, trusted inputs.
//
// Writing the SDK-owned manifest (`generate --out sdk/typescript/native-integrity.json`) holds the
// cooperative integrity lock that build:node also holds (scripts/native-lock.mjs), so the two never
// replace each other's manifest; `--out` never overwrites an existing file in any case.
//
// Callers (milestone M4.2.1b phase 2): scripts/build-node-addon.mjs writes the local manifest of a
// host build (through scripts/native-publication.mjs); scripts/make-platform-package.mjs and
// scripts/check-package-artifacts.mjs validate manifests with validateManifestBytes(). Since
// phase 3 the SDK's native loader (sdk/typescript/src/native/verified-load.ts) reads and validates
// the SDK's manifest before loading an addon; it never writes one. The supported targets come from
// scripts/native-targets.mjs (PLATFORM_TARGETS, ADDON_FILE), which a test keeps in step with the
// SDK's own table.

import { createHash } from 'node:crypto';
import {
  closeSync,
  constants,
  fstatSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
  writeSync,
} from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { TextDecoder } from 'node:util';

import { LockRefusal, acquireIntegrityLock, integrityLockPath } from './native-lock.mjs';
import { ADDON_FILE, PLATFORM_TARGETS } from './native-targets.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export const MANIFEST_SCHEMA = 'solqrypt-native-integrity/1';
export const MANIFEST_ALGORITHM = 'sha256';
export const MANIFEST_CHANNELS = ['local', 'release'];
export const MAX_MANIFEST_BYTES = 16_384;
export const MAX_ARTIFACT_BYTES = 67_108_864;

const SDK_VERSION = /^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$/;

/** Supported targets, sorted by id (the canonical entry order). */
export const MANIFEST_TARGETS = PLATFORM_TARGETS.map((target) => ({
  id: target.id,
  packageName: target.packageName,
  file: ADDON_FILE,
})).sort((left, right) => (left.id < right.id ? -1 : left.id > right.id ? 1 : 0));

class InputError extends Error {}
class UsageError extends Error {}

/** Reads the exact SDK version from sdk/typescript/package.json. */
export function readSdkVersion(packageJsonPath = join(root, 'sdk', 'typescript', 'package.json')) {
  let manifest;
  try {
    manifest = JSON.parse(readFileSync(packageJsonPath, 'utf8'));
  } catch (error) {
    throw new InputError(
      `cannot read the SDK package.json at ${packageJsonPath}: ${String(error)}`,
    );
  }
  if (manifest?.name !== '@solqrypt/sdk') {
    throw new InputError(`${packageJsonPath} is not the package.json of @solqrypt/sdk`);
  }
  if (typeof manifest.version !== 'string' || !SDK_VERSION.test(manifest.version)) {
    throw new InputError(`${packageJsonPath} has no valid version`);
  }
  return manifest.version;
}

/** Parses `<id>=<file>`. The file part is everything after the first `=`. */
export function parseTargetArgument(text) {
  const separator = typeof text === 'string' ? text.indexOf('=') : -1;
  if (separator <= 0 || separator === text.length - 1) {
    throw new UsageError(`--target expects <id>=<file>, got: ${String(text)}`);
  }
  return { id: text.slice(0, separator), file: text.slice(separator + 1) };
}

/** Checks the channel and the set of targets before any file is read. */
export function checkTargetSelection(channel, targets) {
  if (!MANIFEST_CHANNELS.includes(channel)) {
    throw new UsageError(`--channel must be release or local, got: ${String(channel)}`);
  }
  const known = MANIFEST_TARGETS.map((target) => target.id);
  const seen = new Set();
  for (const { id } of targets) {
    if (!known.includes(id)) {
      throw new InputError(`unknown target ${id} (supported: ${known.join(', ')})`);
    }
    if (seen.has(id)) {
      throw new InputError(`target ${id} is given more than once`);
    }
    seen.add(id);
  }
  if (channel === 'release') {
    const missing = known.filter((id) => !seen.has(id));
    if (missing.length > 0) {
      throw new InputError(
        `a release manifest needs every supported target; missing: ${missing.join(', ')}`,
      );
    }
  } else if (targets.length !== 1) {
    throw new InputError(
      `a local manifest needs exactly one target; got ${String(targets.length)}`,
    );
  }
}

/**
 * File access used by the generator. Every artifact and manifest is read through one opened
 * descriptor: the file type, the size and the timestamps come from that descriptor, and the bytes
 * are read from it. Tests replace these functions to make files change at exact points.
 */
export const nodeFileIo = {
  // O_NONBLOCK, where the platform has it, keeps a FIFO or another special file from blocking the
  // open; such a file is then rejected because it is not a regular file. Windows has no O_NONBLOCK.
  open: (path) => openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0)),
  fstat: (descriptor) => fstatSync(descriptor, { bigint: true }),
  stat: (path) => statSync(path, { bigint: true }),
  read: (descriptor, buffer, offset, length, position) =>
    readSync(descriptor, buffer, offset, length, position),
  close: (descriptor) => closeSync(descriptor),
};

/** Size of each read call. */
export const READ_CHUNK_BYTES = 1_048_576;

function errorCode(error) {
  return error?.code ?? (error instanceof Error ? error.message : String(error));
}

/** The metadata compared before and after reading. */
function fileIdentity(stats) {
  return {
    dev: stats.dev,
    ino: stats.ino,
    size: stats.size,
    mtimeNs: stats.mtimeNs,
    ctimeNs: stats.ctimeNs,
  };
}

function sameIdentity(left, right) {
  return (
    left.dev === right.dev &&
    left.ino === right.ino &&
    left.size === right.size &&
    left.mtimeNs === right.mtimeNs &&
    left.ctimeNs === right.ctimeNs
  );
}

/**
 * One pass over the first `limit` bytes of an open file, from offset 0. Never reads more than
 * `limit` bytes in total. Returns how many bytes were read, their SHA-256 and, if asked, the bytes.
 */
function readPass(io, descriptor, limit, chunkSize, keepBytes, headerLimit = 0) {
  const hash = createHash('sha256');
  const chunks = [];
  const header = Buffer.alloc(headerLimit);
  let headerLength = 0;
  const buffer = Buffer.alloc(Math.max(1, Math.min(chunkSize, limit)));
  let position = 0;
  while (position < limit) {
    const wanted = Math.min(buffer.length, limit - position);
    const count = io.read(descriptor, buffer, 0, wanted, position);
    if (!Number.isSafeInteger(count) || count < 0 || count > wanted) {
      throw new InputError(
        `inconsistent read result (${String(count)} for ${String(wanted)} bytes)`,
      );
    }
    if (count === 0) {
      break;
    }
    hash.update(buffer.subarray(0, count));
    if (headerLength < headerLimit) {
      headerLength += buffer.copy(
        header,
        headerLength,
        0,
        Math.min(count, headerLimit - headerLength),
      );
    }
    if (keepBytes) {
      chunks.push(Buffer.from(buffer.subarray(0, count)));
    }
    position += count;
  }
  return {
    count: position,
    sha256: hash.digest('hex'),
    bytes: keepBytes ? Buffer.concat(chunks) : undefined,
    header: header.subarray(0, headerLength),
  };
}

/**
 * Reads a regular file through one descriptor and checks that it was stable while it was read.
 *
 *   - The file type, size and timestamps are taken from the opened descriptor (fstat).
 *   - A size outside [minBytes, maxBytes] is rejected before anything is read.
 *   - Each pass reads at most size + 1 bytes: a file that grew is detected without reading the
 *     rest of it, and a file that shrank yields fewer bytes. Either way it is rejected.
 *   - `passes` = 2 reads the file a second time and requires the same digest.
 *   - The descriptor's device, inode, size, modification time and change time must be the same
 *     before and after reading, and the path must still name the same file.
 *   - The descriptor is closed on every path.
 *
 * These checks detect many concurrent modifications, but not all: a change that restores the
 * same timestamps, or that falls within the file system's timestamp granularity and between or
 * after the reads, can go unnoticed. Nothing here is atomic. Inputs must be stable and trusted.
 */
export function readStableRegularFile(
  path,
  {
    label,
    minBytes,
    maxBytes,
    sizeProblem,
    passes = 1,
    keepBytes = false,
    headerBytes = 0,
    io = nodeFileIo,
    chunkSize = READ_CHUNK_BYTES,
  },
) {
  let descriptor;
  try {
    descriptor = io.open(path);
  } catch (error) {
    // Windows refuses to open a directory for reading; report it like the descriptor check does.
    if (error?.code === 'EISDIR') {
      throw new InputError(`${label} ${path} is not a regular file`);
    }
    throw new InputError(`cannot read ${label} ${path}: ${errorCode(error)}`);
  }
  try {
    let before;
    try {
      before = io.fstat(descriptor);
    } catch (error) {
      throw new InputError(`cannot read ${label} ${path}: ${errorCode(error)}`);
    }
    if (!before.isFile()) {
      throw new InputError(`${label} ${path} is not a regular file`);
    }
    if (before.size < BigInt(minBytes) || before.size > BigInt(maxBytes)) {
      throw new InputError(sizeProblem(before.size));
    }
    const size = Number(before.size);
    const changed = () => new InputError(`${label} ${path} changed while it was read`);
    const results = [];
    for (let pass = 0; pass < passes; pass += 1) {
      let result;
      try {
        result = readPass(
          io,
          descriptor,
          size + 1,
          chunkSize,
          keepBytes && pass === 0,
          pass === 0 ? headerBytes : 0,
        );
      } catch (error) {
        if (error instanceof InputError) {
          throw new InputError(`cannot read ${label} ${path}: ${error.message}`);
        }
        throw new InputError(`cannot read ${label} ${path}: ${errorCode(error)}`);
      }
      if (result.count !== size) {
        throw changed();
      }
      if (results.length > 0 && result.sha256 !== results[0].sha256) {
        throw changed();
      }
      results.push(result);
    }
    let after;
    try {
      after = io.fstat(descriptor);
    } catch (error) {
      throw new InputError(`cannot read ${label} ${path}: ${errorCode(error)}`);
    }
    if (!sameIdentity(fileIdentity(before), fileIdentity(after))) {
      throw changed();
    }
    let current;
    try {
      current = io.stat(path);
    } catch {
      throw new InputError(`${label} ${path} was removed or replaced while it was read`);
    }
    if (current.dev !== before.dev || current.ino !== before.ino) {
      throw new InputError(`${label} ${path} was removed or replaced while it was read`);
    }
    return { size, sha256: results[0].sha256, bytes: results[0].bytes, header: results[0].header };
  } finally {
    io.close(descriptor);
  }
}

/**
 * Size and SHA-256 of one artifact file. The file is read twice through the same descriptor; both
 * reads must give the same digest (see readStableRegularFile for the checks and their limits).
 */
export function measureArtifact(
  path,
  { io = nodeFileIo, chunkSize = READ_CHUNK_BYTES, headerBytes = 0 } = {},
) {
  const { size, sha256, header } = readStableRegularFile(path, {
    label: 'artifact',
    minBytes: 1,
    maxBytes: MAX_ARTIFACT_BYTES,
    sizeProblem: (actual) =>
      `artifact ${path} has ${String(actual)} bytes; allowed is 1 to ${String(MAX_ARTIFACT_BYTES)}`,
    passes: 2,
    headerBytes,
    io,
    chunkSize,
  });
  // The leading bytes (for a binary-format check) come from the first of the two checked reads.
  return headerBytes > 0 ? { size, sha256, header } : { size, sha256 };
}

/**
 * The bytes of an artifact file, with the same checks as measureArtifact (two reads through one
 * descriptor, both digests equal, bounded to 64 MiB, non-blocking, regular files only). Used by
 * the release import-table check of Windows artifacts (scripts/pe-imports.mjs). Returns
 * `{ size, sha256, bytes }`.
 */
export function readArtifactBytes(path, { io = nodeFileIo, chunkSize = READ_CHUNK_BYTES } = {}) {
  const { size, sha256, bytes } = readStableRegularFile(path, {
    label: 'artifact',
    minBytes: 1,
    maxBytes: MAX_ARTIFACT_BYTES,
    sizeProblem: (actual) =>
      `artifact ${path} has ${String(actual)} bytes; allowed is 1 to ${String(MAX_ARTIFACT_BYTES)}`,
    passes: 2,
    keepBytes: true,
    io,
    chunkSize,
  });
  return { size, sha256, bytes };
}

/**
 * Writes `length` bytes of `buffer` to `descriptor` completely. A short write is continued with
 * the remaining bytes; a write that reports no progress, a negative, non-integer or too large count
 * is an error (milestone M4.2.1b phase 2 revision 3, review finding P2-F04). Errors of the write
 * itself (for example EFBIG when a file-size limit is reached, or ENOSPC) are passed on.
 */
export function writeFully(write, descriptor, buffer, length) {
  let written = 0;
  while (written < length) {
    const count = write(descriptor, buffer, written, length - written);
    if (!Number.isSafeInteger(count) || count <= 0 || count > length - written) {
      throw new InputError(
        `inconsistent write result (${String(count)} for ${String(length - written)} bytes)`,
      );
    }
    written += count;
  }
}

/**
 * Copies a regular artifact file to a new file (never replacing one), with the same descriptor
 * protections as readStableRegularFile: the source is opened without blocking (a FIFO or another
 * special file is rejected before any read), its type and size are checked on the descriptor, at
 * most size + 1 bytes are read, its metadata must not change, and both descriptors are closed on
 * every path. Every write is completed (writeFully), and the size of the written file, taken from
 * its own descriptor, must equal the source size before the copy is reported. The destination is
 * removed again if the copy fails; an existing destination is never opened or changed. Returns the
 * number of bytes. `write` and `fstatOutput` can be replaced by tests.
 */
export function copyRegularFile(
  source,
  destination,
  {
    io = nodeFileIo,
    chunkSize = READ_CHUNK_BYTES,
    maxBytes = MAX_ARTIFACT_BYTES,
    write = (descriptor, buffer, offset, length) => writeSync(descriptor, buffer, offset, length),
    fstatOutput = (descriptor) => fstatSync(descriptor, { bigint: true }),
  } = {},
) {
  let input;
  try {
    input = io.open(source);
  } catch (error) {
    if (error?.code === 'EISDIR') {
      throw new InputError(`artifact ${source} is not a regular file`);
    }
    throw new InputError(`cannot read artifact ${source}: ${errorCode(error)}`);
  }
  let output;
  let complete = false;
  try {
    const before = io.fstat(input);
    if (!before.isFile()) {
      throw new InputError(`artifact ${source} is not a regular file`);
    }
    if (before.size < 1n || before.size > BigInt(maxBytes)) {
      throw new InputError(
        `artifact ${source} has ${String(before.size)} bytes; allowed is 1 to ${String(maxBytes)}`,
      );
    }
    const size = Number(before.size);
    output = openSync(destination, 'wx');
    const buffer = Buffer.alloc(Math.max(1, Math.min(chunkSize, size + 1)));
    let position = 0;
    while (position <= size) {
      const wanted = Math.min(buffer.length, size + 1 - position);
      const count = io.read(input, buffer, 0, wanted, position);
      if (!Number.isSafeInteger(count) || count < 0 || count > wanted) {
        throw new InputError(`cannot read artifact ${source}: inconsistent read result`);
      }
      if (count === 0) {
        break;
      }
      try {
        writeFully(write, output, buffer, count);
      } catch (error) {
        throw new InputError(
          `cannot write the copy ${destination} of artifact ${source}: ${error instanceof InputError ? error.message : errorCode(error)}`,
        );
      }
      position += count;
    }
    if (position !== size || !sameIdentity(fileIdentity(before), fileIdentity(io.fstat(input)))) {
      throw new InputError(`artifact ${source} changed while it was copied`);
    }
    const writtenSize = fstatOutput(output).size;
    if (writtenSize !== before.size) {
      throw new InputError(
        `the copy ${destination} of artifact ${source} has ${String(writtenSize)} bytes, not ${String(before.size)}`,
      );
    }
    complete = true;
    return size;
  } finally {
    if (output !== undefined) {
      closeSync(output);
      if (!complete) {
        rmSync(destination, { force: true });
      }
    }
    io.close(input);
  }
}

/** The manifest object for the given channel and artifact files. */
export function buildManifest({
  sdkVersion,
  channel,
  targets,
  io = nodeFileIo,
  chunkSize = READ_CHUNK_BYTES,
}) {
  if (typeof sdkVersion !== 'string' || !SDK_VERSION.test(sdkVersion)) {
    throw new InputError(`invalid SDK version: ${String(sdkVersion)}`);
  }
  checkTargetSelection(channel, targets);
  const entries = MANIFEST_TARGETS.filter((definition) =>
    targets.some((target) => target.id === definition.id),
  ).map((definition) => {
    const { file } = targets.find((target) => target.id === definition.id);
    const { size, sha256 } = measureArtifact(file, { io, chunkSize });
    return {
      id: definition.id,
      packageName: definition.packageName,
      file: definition.file,
      size,
      sha256,
    };
  });
  return {
    schema: MANIFEST_SCHEMA,
    sdkVersion,
    channel,
    algorithm: MANIFEST_ALGORITHM,
    targets: entries,
  };
}

/** Canonical text: the same bytes that the SDK validator's serializeManifest produces. */
export function serializeManifest(manifest) {
  const ordered = {
    schema: manifest.schema,
    sdkVersion: manifest.sdkVersion,
    channel: manifest.channel,
    algorithm: manifest.algorithm,
    targets: manifest.targets.map((entry) => ({
      id: entry.id,
      packageName: entry.packageName,
      file: entry.file,
      size: entry.size,
      sha256: entry.sha256,
    })),
  };
  return `${JSON.stringify(ordered, null, 2)}\n`;
}

/**
 * Reads a manifest file through one descriptor, in a single pass that never reads more than
 * MAX_MANIFEST_BYTES + 1 bytes: a file that is larger when measured is rejected before reading,
 * and a file that grows afterwards is rejected after at most size + 1 bytes.
 */
export function readManifestFile(path, { io = nodeFileIo, chunkSize = READ_CHUNK_BYTES } = {}) {
  const { bytes } = readStableRegularFile(path, {
    label: 'manifest',
    minBytes: 0,
    maxBytes: MAX_MANIFEST_BYTES,
    sizeProblem: (actual) =>
      `manifest ${path} is larger than ${String(MAX_MANIFEST_BYTES)} bytes (${String(actual)})`,
    passes: 1,
    keepBytes: true,
    io,
    chunkSize,
  });
  return bytes;
}

const MANIFEST_KEYS = ['schema', 'sdkVersion', 'channel', 'algorithm', 'targets'];
const ENTRY_KEYS = ['id', 'packageName', 'file', 'size', 'sha256'];
const SHA256_HEX = /^[0-9a-f]{64}$/;

function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function sameKeys(record, expected) {
  const keys = Object.keys(record);
  return keys.length === expected.length && expected.every((key) => Object.hasOwn(record, key));
}

/** The first schema problem of a parsed manifest, or undefined. */
function schemaProblem(value) {
  if (!isRecord(value) || !sameKeys(value, MANIFEST_KEYS)) {
    return `the manifest must be an object with exactly the keys ${MANIFEST_KEYS.join(', ')}`;
  }
  if (value.schema !== MANIFEST_SCHEMA) {
    return `unsupported schema ${JSON.stringify(value.schema)}`;
  }
  if (typeof value.sdkVersion !== 'string' || !SDK_VERSION.test(value.sdkVersion)) {
    return 'invalid sdkVersion';
  }
  if (!MANIFEST_CHANNELS.includes(value.channel)) {
    return `invalid channel ${JSON.stringify(value.channel)}`;
  }
  if (value.algorithm !== MANIFEST_ALGORITHM) {
    return `unsupported algorithm ${JSON.stringify(value.algorithm)}`;
  }
  if (!Array.isArray(value.targets)) {
    return 'targets must be an array';
  }
  let previous;
  for (const entry of value.targets) {
    if (!isRecord(entry) || !sameKeys(entry, ENTRY_KEYS)) {
      return `every target entry must have exactly the keys ${ENTRY_KEYS.join(', ')}`;
    }
    const definition = MANIFEST_TARGETS.find((target) => target.id === entry.id);
    if (definition === undefined) {
      return `unknown target ${JSON.stringify(entry.id)}`;
    }
    if (previous !== undefined && !(previous < entry.id)) {
      return 'target entries must be sorted by id, each id once';
    }
    previous = entry.id;
    if (entry.packageName !== definition.packageName || entry.file !== definition.file) {
      return `target ${entry.id} names another package or file`;
    }
    if (!Number.isSafeInteger(entry.size) || entry.size < 1 || entry.size > MAX_ARTIFACT_BYTES) {
      return `target ${entry.id} has an invalid size`;
    }
    if (typeof entry.sha256 !== 'string' || !SHA256_HEX.test(entry.sha256)) {
      return `target ${entry.id} has an invalid sha256 (64 lowercase hexadecimal digits)`;
    }
  }
  if (value.channel === 'release' && value.targets.length !== MANIFEST_TARGETS.length) {
    return `a release manifest must pin every supported target (${MANIFEST_TARGETS.map((target) => target.id).join(', ')})`;
  }
  if (value.channel === 'local' && value.targets.length !== 1) {
    return 'a local manifest must pin exactly one target';
  }
  return undefined;
}

/**
 * Validates manifest bytes for the scripts, with the rules of the SDK validator
 * (sdk/typescript/src/native/integrity.ts, which the scripts cannot import): size bound, no
 * byte-order mark, strict UTF-8, JSON, the schema and channel rules, canonical bytes, then the
 * exact SDK version and the channel when they are given. A test runs both validators on the same
 * inputs. Returns `{ ok: true, manifest }` or `{ ok: false, problem }`; never throws.
 */
export function validateManifestBytes(bytes, { sdkVersion, channel } = {}) {
  const fail = (problem) => ({ ok: false, problem });
  if (!(bytes instanceof Uint8Array)) {
    return fail('the manifest is not a byte array');
  }
  if (bytes.length === 0) {
    return fail('the manifest is empty');
  }
  if (bytes.length > MAX_MANIFEST_BYTES) {
    return fail(`the manifest is larger than ${String(MAX_MANIFEST_BYTES)} bytes`);
  }
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return fail('the manifest starts with a byte-order mark');
  }
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return fail('the manifest is not valid UTF-8');
  }
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    return fail('the manifest is not valid JSON');
  }
  const problem = schemaProblem(value);
  if (problem !== undefined) {
    return fail(problem);
  }
  if (text !== serializeManifest(value)) {
    return fail('the manifest is not in canonical form');
  }
  if (sdkVersion !== undefined && value.sdkVersion !== sdkVersion) {
    return fail(
      `the manifest is for SDK version ${value.sdkVersion}, not for ${String(sdkVersion)}`,
    );
  }
  if (channel !== undefined && value.channel !== channel) {
    return fail(`the manifest channel is ${value.channel}, but ${String(channel)} is required`);
  }
  return { ok: true, manifest: value };
}

/** Describes the first difference between two manifest texts, for the check report. */
function describeDifference(expectedText, actualBytes) {
  const actualText = actualBytes.toString('utf8');
  const expectedLines = expectedText.split('\n');
  const actualLines = actualText.split('\n');
  for (let index = 0; index < Math.max(expectedLines.length, actualLines.length); index += 1) {
    if (expectedLines[index] !== actualLines[index]) {
      return `line ${String(index + 1)}: expected ${JSON.stringify(expectedLines[index] ?? '<end of file>')}, found ${JSON.stringify(actualLines[index] ?? '<end of file>')}`;
    }
  }
  return 'the files differ in their bytes (for example a byte-order mark or invalid UTF-8)';
}

/**
 * Compares a manifest file with the manifest the given artifacts produce. Returns
 * `{ ok: true }` or `{ ok: false, problem }`. Input errors throw.
 */
export function checkManifest({
  manifestPath,
  sdkVersion,
  channel,
  targets,
  io = nodeFileIo,
  chunkSize = READ_CHUNK_BYTES,
}) {
  const actual = readManifestFile(manifestPath, { io, chunkSize });
  const expected = serializeManifest(
    buildManifest({ sdkVersion, channel, targets, io, chunkSize }),
  );
  if (Buffer.compare(actual, Buffer.from(expected, 'utf8')) === 0) {
    return { ok: true };
  }
  return { ok: false, problem: describeDifference(expected, actual) };
}

function parseCommandLine(argv) {
  const [command, ...rest] = argv;
  if (command !== 'generate' && command !== 'check') {
    throw new UsageError('the first argument must be generate or check');
  }
  const options = { command, targets: [] };
  for (let index = 0; index < rest.length; index += 1) {
    const flag = rest[index];
    const value = rest[index + 1];
    const takeValue = () => {
      if (value === undefined || value.startsWith('--')) {
        throw new UsageError(`${flag} needs a value`);
      }
      index += 1;
      return value;
    };
    if (flag === '--channel' && options.channel === undefined) {
      options.channel = takeValue();
    } else if (flag === '--target') {
      options.targets.push(parseTargetArgument(takeValue()));
    } else if (flag === '--out' && command === 'generate' && options.out === undefined) {
      options.out = takeValue();
    } else if (flag === '--manifest' && command === 'check' && options.manifest === undefined) {
      options.manifest = takeValue();
    } else {
      throw new UsageError(`unexpected argument: ${String(flag)}`);
    }
  }
  if (options.channel === undefined) {
    throw new UsageError('--channel is required');
  }
  if (options.targets.length === 0) {
    throw new UsageError('at least one --target is required');
  }
  if (command === 'check' && options.manifest === undefined) {
    throw new UsageError('check needs --manifest <file>');
  }
  return options;
}

const SDK_MANIFEST_NAME = 'native-integrity.json';

/** The path with its directory resolved through symbolic links where it exists. */
function canonicalPath(file) {
  const absolute = resolve(file);
  try {
    return join(realpathSync(dirname(absolute)), basename(absolute));
  } catch {
    return absolute;
  }
}

/**
 * True when `file` names the SDK-owned manifest (sdk/typescript/native-integrity.json of this
 * repository). Writing it requires the integrity lock (scripts/native-lock.mjs), shared with
 * `build:node`. Case is ignored on Windows.
 */
export function isSdkManifestPath(
  file,
  {
    sdkManifest = join(root, 'sdk', 'typescript', SDK_MANIFEST_NAME),
    platform = process.platform,
  } = {},
) {
  const left = canonicalPath(file);
  const right = canonicalPath(sdkManifest);
  return platform === 'win32' ? left.toLowerCase() === right.toLowerCase() : left === right;
}

const USAGE = [
  'usage: native-manifest.mjs generate --channel <release|local> --target <id>=<file> ... [--out <file>]',
  '       native-manifest.mjs check --manifest <file> --channel <release|local> --target <id>=<file> ...',
].join('\n');

export function main(argv) {
  try {
    const options = parseCommandLine(argv);
    const targets = options.targets.map(({ id, file }) => ({ id, file: resolve(file) }));
    const sdkVersion = readSdkVersion();
    if (options.command === 'generate') {
      checkTargetSelection(options.channel, targets);
      const text = serializeManifest(
        buildManifest({ sdkVersion, channel: options.channel, targets }),
      );
      if (options.out === undefined) {
        process.stdout.write(text);
      } else {
        // The SDK manifest is written only while holding the lock that build:node also holds.
        const release = isSdkManifestPath(options.out)
          ? acquireIntegrityLock({
              lockPath: integrityLockPath(root),
              purpose: `manifest generation (${options.channel})`,
            })
          : undefined;
        try {
          writeFileSync(resolve(options.out), text, { flag: 'wx' });
        } finally {
          release?.();
        }
        console.error(
          `Native integrity manifest (${options.channel}) written to ${resolve(options.out)}`,
        );
      }
      return 0;
    }
    checkTargetSelection(options.channel, targets);
    const result = checkManifest({
      manifestPath: resolve(options.manifest),
      sdkVersion,
      channel: options.channel,
      targets,
    });
    if (!result.ok) {
      console.error(
        `FAIL: ${resolve(options.manifest)} does not match the given artifacts: ${result.problem}`,
      );
      return 1;
    }
    console.error(`OK: ${resolve(options.manifest)} matches the given artifacts`);
    return 0;
  } catch (error) {
    if (error instanceof UsageError) {
      console.error(`FAIL: ${error.message}\n${USAGE}`);
      return 2;
    }
    if (error instanceof InputError || error instanceof LockRefusal) {
      console.error(`FAIL: ${error.message}`);
      return 1;
    }
    if (error?.code === 'EEXIST') {
      console.error(`FAIL: refusing to overwrite an existing file: ${error.path ?? ''}`);
      return 1;
    }
    console.error(`FAIL: ${error instanceof Error ? error.message : String(error)}`);
    return 1;
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = main(process.argv.slice(2));
}
