/**
 * Native integrity manifest, schema 1: strict validation and canonical serialization.
 * Internal, not part of the public API.
 *
 * The manifest pins, for one exact SDK version, the size and SHA-256 digest of the native addon
 * file allowed for each supported target. It is produced by `scripts/native-manifest.mjs` from
 * the actual artifact files; this module never computes or regenerates digests.
 *
 * This module is pure: it imports no Node.js built-in and performs no I/O. Since milestone
 * M4.2.1b phase 3 the verified native loader (`verified-load.ts`) validates the SDK's own
 * manifest with `parseManifest` on every `loadNodeBackend()` call, binds the entry of the running
 * host, and checks the addon file against it before loading.
 *
 * Validation is strict. Besides the schema rules below, the manifest bytes must be exactly the
 * canonical serialization of the validated content (fixed key order, two-space indentation, LF
 * line endings, one final newline). This rejects what `JSON.parse` would otherwise accept
 * silently: duplicate keys (the last one wins), escaped characters, other spellings of a number,
 * other whitespace, CRLF and reordered keys. A byte-order mark and invalid UTF-8 are rejected
 * before parsing.
 */

import { NATIVE_ADDON_FILE, NATIVE_TARGETS, type NativeTarget } from './resolve.js';

export const MANIFEST_SCHEMA = 'solqrypt-native-integrity/1';
export const MANIFEST_ALGORITHM = 'sha256';

/** `release`: produced by the release pipeline from the packaged files. `local`: one host build. */
export type ManifestChannel = 'release' | 'local';
export const MANIFEST_CHANNELS: readonly ManifestChannel[] = ['local', 'release'];

/** Upper bound for a manifest file. A canonical release manifest is well under 1 KiB. */
export const MAX_MANIFEST_BYTES = 16_384;

/** Upper bound for a native addon file: 64 MiB. */
export const MAX_ARTIFACT_BYTES = 67_108_864;

/** Allowed spelling of `sdkVersion`: printable ASCII used by semantic versions, at most 64 characters. */
const SDK_VERSION = /^[0-9A-Za-z][0-9A-Za-z.+-]{0,63}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;

const MANIFEST_KEYS = ['schema', 'sdkVersion', 'channel', 'algorithm', 'targets'] as const;
const ENTRY_KEYS = ['id', 'packageName', 'file', 'size', 'sha256'] as const;

export interface IntegrityTargetDefinition {
  /** `<platform>-<arch>-<runtime>`, for example `linux-x64-gnu`. */
  readonly id: string;
  readonly packageName: string;
  readonly file: string;
}

export interface IntegrityEntry {
  readonly id: string;
  readonly packageName: string;
  readonly file: string;
  readonly size: number;
  readonly sha256: string;
}

export interface IntegrityManifest {
  readonly schema: typeof MANIFEST_SCHEMA;
  readonly sdkVersion: string;
  readonly channel: ManifestChannel;
  readonly algorithm: typeof MANIFEST_ALGORITHM;
  readonly targets: readonly IntegrityEntry[];
}

/** The manifest id of a supported target. */
export function integrityTargetId(target: NativeTarget): string {
  return `${target.platform}-${target.arch}-${target.runtime}`;
}

/**
 * Every target a manifest may name, derived from the SDK's platform table, sorted by id (the
 * canonical order of manifest entries).
 */
export const INTEGRITY_TARGETS: readonly IntegrityTargetDefinition[] = NATIVE_TARGETS.map(
  (target) => ({
    id: integrityTargetId(target),
    packageName: target.packageName,
    file: NATIVE_ADDON_FILE,
  }),
).sort((left, right) => compareIds(left.id, right.id));

function compareIds(left: string, right: string): number {
  if (left < right) {
    return -1;
  }
  return left > right ? 1 : 0;
}

/** The canonical text of a manifest: the only byte sequence that validation accepts for it. */
export function serializeManifest(manifest: IntegrityManifest): string {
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

export interface ManifestExpectation {
  /** The version of the running SDK; compared exactly, without ranges. */
  readonly sdkVersion: string;
  /** When given, the manifest must have exactly this channel (a release check passes `release`). */
  readonly channel?: ManifestChannel;
}

export type ManifestValidation =
  | { readonly ok: true; readonly manifest: IntegrityManifest }
  | { readonly ok: false; readonly problem: string };

function failure(problem: string): ManifestValidation {
  return { ok: false, problem };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Describes how the keys of `record` differ from `expected`, or returns `undefined`. */
function keyProblem(
  record: Record<string, unknown>,
  expected: readonly string[],
  where: string,
): string | undefined {
  const keys = Object.keys(record);
  const unknown = keys.filter((key) => !expected.includes(key));
  if (unknown.length > 0) {
    return `${where} has unknown field(s): ${unknown.join(', ')}`;
  }
  const missing = expected.filter((key) => !keys.includes(key));
  if (missing.length > 0) {
    return `${where} is missing field(s): ${missing.join(', ')}`;
  }
  return undefined;
}

function entryProblem(value: unknown, index: number): string | undefined {
  const where = `targets[${String(index)}]`;
  if (!isRecord(value)) {
    return `${where} is not an object`;
  }
  const keys = keyProblem(value, ENTRY_KEYS, where);
  if (keys !== undefined) {
    return keys;
  }
  const definition = INTEGRITY_TARGETS.find((target) => target.id === value['id']);
  if (definition === undefined) {
    return `${where}.id is not a supported target (expected one of ${INTEGRITY_TARGETS.map((target) => target.id).join(', ')})`;
  }
  if (value['packageName'] !== definition.packageName) {
    return `${where}.packageName must be ${definition.packageName} for ${definition.id}`;
  }
  if (value['file'] !== definition.file) {
    return `${where}.file must be ${definition.file}`;
  }
  const size = value['size'];
  if (
    typeof size !== 'number' ||
    !Number.isSafeInteger(size) ||
    size < 1 ||
    size > MAX_ARTIFACT_BYTES
  ) {
    return `${where}.size must be an integer from 1 to ${String(MAX_ARTIFACT_BYTES)}`;
  }
  const digest = value['sha256'];
  if (typeof digest !== 'string' || !SHA256_HEX.test(digest)) {
    return `${where}.sha256 must be exactly 64 lowercase hexadecimal characters`;
  }
  return undefined;
}

/** Validates the parsed content (not its bytes) against schema 1. */
function validateContent(value: unknown): ManifestValidation {
  if (!isRecord(value)) {
    return failure('the manifest is not a JSON object');
  }
  const keys = keyProblem(value, MANIFEST_KEYS, 'the manifest');
  if (keys !== undefined) {
    return failure(keys);
  }
  if (value['schema'] !== MANIFEST_SCHEMA) {
    return failure(`unknown schema (expected ${MANIFEST_SCHEMA})`);
  }
  if (value['algorithm'] !== MANIFEST_ALGORITHM) {
    return failure(`unknown algorithm (expected ${MANIFEST_ALGORITHM})`);
  }
  const channel = value['channel'];
  if (channel !== 'release' && channel !== 'local') {
    return failure('unknown channel (expected release or local)');
  }
  const sdkVersion = value['sdkVersion'];
  if (typeof sdkVersion !== 'string' || !SDK_VERSION.test(sdkVersion)) {
    return failure('sdkVersion is missing or not a valid version string');
  }
  const targets = value['targets'];
  if (!Array.isArray(targets)) {
    return failure('targets is not an array');
  }
  for (const [index, entry] of targets.entries()) {
    const problem = entryProblem(entry, index);
    if (problem !== undefined) {
      return failure(problem);
    }
  }
  const entries = targets as IntegrityEntry[];
  const ids = entries.map((entry) => entry.id);
  if (new Set(ids).size !== ids.length) {
    return failure('targets contains the same target more than once');
  }
  if (ids.some((id, index) => index > 0 && compareIds(ids[index - 1] ?? '', id) >= 0)) {
    return failure('targets is not sorted by id');
  }
  if (channel === 'release') {
    const expected = INTEGRITY_TARGETS.map((target) => target.id);
    if (ids.length !== expected.length || ids.some((id, index) => id !== expected[index])) {
      return failure(
        `a release manifest must contain exactly the targets ${expected.join(', ')}; it contains ${ids.length === 0 ? 'none' : ids.join(', ')}`,
      );
    }
  } else if (ids.length !== 1) {
    return failure(
      `a local manifest must contain exactly one target; it contains ${String(ids.length)}`,
    );
  }
  return {
    ok: true,
    manifest: {
      schema: MANIFEST_SCHEMA,
      sdkVersion,
      channel,
      algorithm: MANIFEST_ALGORITHM,
      targets: entries.map((entry) => ({
        id: entry.id,
        packageName: entry.packageName,
        file: entry.file,
        size: entry.size,
        sha256: entry.sha256,
      })),
    },
  };
}

/**
 * Validates manifest bytes. Returns the manifest, or a description of the first problem found.
 * Never throws for any input.
 */
export function parseManifest(
  bytes: Uint8Array,
  expected: ManifestExpectation,
): ManifestValidation {
  if (!(bytes instanceof Uint8Array)) {
    return failure('the manifest is not a byte array');
  }
  if (bytes.length === 0) {
    return failure('the manifest is empty');
  }
  if (bytes.length > MAX_MANIFEST_BYTES) {
    return failure(
      `the manifest is larger than ${String(MAX_MANIFEST_BYTES)} bytes (${String(bytes.length)})`,
    );
  }
  if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return failure('the manifest starts with a byte-order mark');
  }
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return failure('the manifest is not valid UTF-8');
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return failure('the manifest is not valid JSON');
  }
  const content = validateContent(value);
  if (!content.ok) {
    return content;
  }
  if (serializeManifest(content.manifest) !== text) {
    return failure(
      'the manifest is not in canonical form (duplicate keys, key order, whitespace, line endings, or the spelling of a string or number differ from the generated form)',
    );
  }
  if (content.manifest.sdkVersion !== expected.sdkVersion) {
    return failure(
      `the manifest is for SDK version ${content.manifest.sdkVersion}, but this SDK is version ${expected.sdkVersion}`,
    );
  }
  if (expected.channel !== undefined && content.manifest.channel !== expected.channel) {
    return failure(
      `the manifest channel is ${content.manifest.channel}, but ${expected.channel} is required`,
    );
  }
  return content;
}
