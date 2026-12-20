/**
 * Verified native loading (milestone M4.2.1b phase 3; design decisions D1, D2, D4/L2, D5, D6).
 * Internal, not part of the public API: `loadNodeBackend()` in `node.ts` is its only production
 * caller and supplies the real file system, hash function, package resolution and loader.
 *
 * This module is pure: it imports no Node.js built-in. Everything it needs comes in through
 * {@link VerifiedLoadEnvironment}, so every step and every failure can be tested with injected
 * functions, including file-system behaviour that Windows does not allow with real files.
 *
 * Order of operations, on every call (nothing is cached):
 *
 *  1. validate the `addonPath` option (no I/O);
 *  2. select the host target (platform, architecture, Linux C library); unsupported hosts fail;
 *  3. find the running SDK's own package.json (at most three directories above the running
 *     module, name `@solqrypt/sdk`) and read its version;
 *  4. read `native-integrity.json` next to it and validate it with the phase 1 validator for that
 *     exact version; select the entry of the host target;
 *  5. resolve the source: the explicit `addonPath` (alone), otherwise the installed platform
 *     package (metadata and version checks), otherwise, only with a `local` manifest and only
 *     when no platform package is installed, the development build in the SDK's `native/`;
 *  6. canonicalize the addon path (realpath) and check that it stays inside its package or
 *     development directory;
 *  7. Windows: check the canonical directory (D5, `windows-directory.ts`);
 *  8. read the canonical file once through one descriptor and check type, size and SHA-256 against
 *     the manifest entry, file stability and path identity;
 *  9. check the platform package's own `addonSha256`, if present (D6: consistency only);
 * 10. load the canonical path with the supplied loader (`createRequire`), only now;
 * 11. require `nativeVersion()` to equal the SDK version.
 *
 * Every failure throws {@link NativeLoadFailure}; `node.ts` turns it into `RUNTIME_UNAVAILABLE`.
 * There is no fallback after a failure, no option that skips a check, and no digest is ever
 * computed for the manifest: the SDK only reads it.
 *
 * Verification and loading are two separate operations on a path, not one atomic operation; see
 * the residual limitations in the design document (section 6) and in `node.ts`.
 */

import {
  MAX_ARTIFACT_BYTES,
  MAX_MANIFEST_BYTES,
  integrityTargetId,
  parseManifest,
  type IntegrityEntry,
  type IntegrityManifest,
} from './integrity.js';
import {
  describeUnsupported,
  nativeTargetFor,
  nativeVersionProblem,
  resolveNativePackage,
  type NativeHost,
} from './resolve.js';
import {
  windowsDirectoryProblem,
  type DirectoryEntry,
  type DirectoryPolicy,
} from './windows-directory.js';

/** Upper bound for a package.json read during authorization. */
export const MAX_PACKAGE_JSON_BYTES = 65_536;

/** Size of each read call. */
export const READ_CHUNK_BYTES = 1_048_576;

/** File name of the SDK-owned manifest, next to the SDK's package.json. */
export const SDK_MANIFEST_FILE = 'native-integrity.json';

/** The metadata of an opened file or a path, with 64-bit fields. */
export interface FileStats {
  isFile(): boolean;
  readonly size: bigint;
  readonly dev: bigint;
  readonly ino: bigint;
  readonly mtimeNs: bigint;
  readonly ctimeNs: bigint;
}

export interface VerificationFs {
  /** Opens read-only; non-blocking where the platform supports it (so a FIFO cannot block). */
  open(path: string): number;
  fstat(descriptor: number): FileStats;
  read(
    descriptor: number,
    buffer: Uint8Array,
    offset: number,
    length: number,
    position: number,
  ): number;
  close(descriptor: number): void;
  /** Metadata of a path, following symbolic links. */
  stat(path: string): FileStats;
  /** The canonical path (symbolic links and junctions resolved). */
  realpath(path: string): string;
  /** Entries of a directory, without following symbolic links. */
  readdir(directory: string): DirectoryEntry[];
  /** True when the path exists (stat; never opens it). */
  exists(path: string): boolean;
  /**
   * The kind of the entry at a path, without following a symbolic link or junction there (lstat;
   * never opens it). `missing` only when nothing exists at the path (ENOENT, ENOTDIR); any other
   * failure throws.
   */
  entryKind(path: string): EntryKind;
}

/** The kind of a directory entry, or `missing` when there is none. */
export type EntryKind = DirectoryEntry['kind'] | 'missing';

export interface Sha256 {
  update(bytes: Uint8Array): void;
  /** Lower-case hexadecimal digest. */
  digest(): string;
}

export interface PathApi {
  resolve(...paths: string[]): string;
  join(...paths: string[]): string;
  dirname(path: string): string;
}

export interface VerifiedLoadEnvironment {
  readonly host: NativeHost;
  /** Directory of the running SDK module (for example `<sdk>/dist`). */
  readonly moduleDirectory: string;
  readonly fs: VerificationFs;
  readonly path: PathApi;
  createSha256(): Sha256;
  /**
   * The directories in which Node.js's resolver looks for `packageName` from the SDK, in order
   * (the `node_modules` chain and the global folders).
   */
  packageSearchPaths(packageName: string): readonly string[];
  /**
   * `<package>/package.json` as Node.js's resolver finds it from the SDK, or undefined when it
   * finds nothing (MODULE_NOT_FOUND); other resolver errors throw. It is called only after the
   * package's location was inspected (see `locatePlatformPackageJson`).
   */
  resolvePackageJson(packageName: string): string | undefined;
  /** Loads native code. Called only after every check passed, with the canonical path. */
  load(canonicalPath: string): unknown;
}

export type FailureReason =
  | 'option'
  | 'unsupported-host'
  | 'sdk'
  | 'manifest'
  | 'host-entry'
  | 'source'
  | 'not-found'
  | 'not-regular'
  | 'size'
  | 'digest'
  | 'changed'
  | 'read'
  | 'metadata'
  | 'directory'
  | 'load'
  | 'version';

/** A refusal; the message is safe to show (paths, sizes and digests only, never file content). */
export class NativeLoadFailure extends Error {
  readonly reason: FailureReason;

  constructor(reason: FailureReason, message: string) {
    super(message);
    this.name = 'NativeLoadFailure';
    this.reason = reason;
  }
}

function fail(reason: FailureReason, message: string): never {
  throw new NativeLoadFailure(reason, message);
}

function errorCode(error: unknown): string {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === 'string' && /^[A-Z0-9_]+$/.test(code) ? code : 'an unexpected error';
}

interface ReadOptions {
  readonly label: string;
  /** Bound for files of unknown size (metadata). */
  readonly maxBytes: number;
  /** For artifacts: the exact size the manifest pins; checked before anything is read. */
  readonly expectedSize?: number;
  readonly keepBytes: boolean;
}

interface ReadResult {
  readonly size: number;
  readonly sha256: string;
  readonly bytes: Uint8Array | undefined;
}

function sameFile(left: FileStats, right: FileStats): boolean {
  return left.dev === right.dev && left.ino === right.ino;
}

function sameMetadata(left: FileStats, right: FileStats): boolean {
  return (
    sameFile(left, right) &&
    left.size === right.size &&
    left.mtimeNs === right.mtimeNs &&
    left.ctimeNs === right.ctimeNs
  );
}

/**
 * Reads a regular file once, through one descriptor:
 *  - opened read-only and non-blocking (the environment's `open`); a directory, FIFO, socket,
 *    device or other non-regular file is refused on the opened descriptor before any read;
 *  - a size that differs from `expectedSize`, or exceeds `maxBytes`, is refused before reading;
 *  - at most size + 1 bytes are read, in chunks; an invalid read count, an early end of file or
 *    an extra byte is refused; the SHA-256 is computed from the bytes actually read;
 *  - device, inode, size, modification and change time (nanoseconds where available) must be the
 *    same after reading, and the path must still name the same file;
 *  - the descriptor is closed on every path.
 * Timestamps are not proof of unchanged content, and nothing here is atomic.
 */
export function readRegularFileOnce(
  environment: VerifiedLoadEnvironment,
  path: string,
  options: ReadOptions,
): ReadResult {
  const { fs } = environment;
  let descriptor: number;
  try {
    descriptor = fs.open(path);
  } catch (error) {
    const code = errorCode(error);
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      fail('not-found', `the ${options.label} was not found at ${path}`);
    }
    if (code === 'EISDIR') {
      fail('not-regular', `the ${options.label} at ${path} is not a regular file`);
    }
    fail('read', `the ${options.label} at ${path} could not be opened (${code})`);
  }
  try {
    let before: FileStats;
    try {
      before = fs.fstat(descriptor);
    } catch (error) {
      fail('read', `the ${options.label} at ${path} could not be inspected (${errorCode(error)})`);
    }
    if (!before.isFile()) {
      fail('not-regular', `the ${options.label} at ${path} is not a regular file`);
    }
    if (options.expectedSize !== undefined) {
      if (before.size !== BigInt(options.expectedSize)) {
        fail(
          'size',
          `the ${options.label} at ${path} has ${String(before.size)} bytes, but ${String(options.expectedSize)} are expected`,
        );
      }
    } else if (before.size > BigInt(options.maxBytes)) {
      fail(
        'size',
        `the ${options.label} at ${path} is larger than ${String(options.maxBytes)} bytes (${String(before.size)})`,
      );
    }
    const size = Number(before.size);
    const limit = size + 1;
    const hash = environment.createSha256();
    const kept: Uint8Array | undefined = options.keepBytes ? new Uint8Array(size) : undefined;
    const buffer = new Uint8Array(Math.max(1, Math.min(READ_CHUNK_BYTES, limit)));
    let position = 0;
    while (position < limit) {
      const wanted = Math.min(buffer.length, limit - position);
      let count: number;
      try {
        count = fs.read(descriptor, buffer, 0, wanted, position);
      } catch (error) {
        fail('read', `the ${options.label} at ${path} could not be read (${errorCode(error)})`);
      }
      if (!Number.isSafeInteger(count) || count < 0 || count > wanted) {
        fail(
          'read',
          `the ${options.label} at ${path} could not be read (inconsistent read result ${String(count)} for ${String(wanted)} bytes)`,
        );
      }
      if (count === 0) {
        break;
      }
      const chunk = buffer.subarray(0, count);
      hash.update(chunk);
      if (kept !== undefined && position + count <= size) {
        kept.set(chunk, position);
      }
      position += count;
    }
    if (position < size) {
      fail(
        'changed',
        `the ${options.label} at ${path} ended after ${String(position)} of ${String(size)} bytes while it was read`,
      );
    }
    if (position > size) {
      fail('changed', `the ${options.label} at ${path} grew while it was read`);
    }
    let after: FileStats;
    try {
      after = fs.fstat(descriptor);
    } catch (error) {
      fail('read', `the ${options.label} at ${path} could not be inspected (${errorCode(error)})`);
    }
    if (!sameMetadata(before, after)) {
      fail('changed', `the ${options.label} at ${path} changed while it was read`);
    }
    let current: FileStats;
    try {
      current = fs.stat(path);
    } catch {
      fail('changed', `the ${options.label} at ${path} was removed or replaced while it was read`);
    }
    if (!sameFile(before, current)) {
      fail('changed', `the ${options.label} at ${path} was removed or replaced while it was read`);
    }
    return { size, sha256: hash.digest(), bytes: kept };
  } finally {
    fs.close(descriptor);
  }
}

function decodeJson(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown;
  } catch {
    return undefined;
  }
}

interface SdkLocation {
  readonly directory: string;
  readonly version: string;
}

/**
 * The running SDK's own package.json: at most three directories above the running module (the
 * browser test build compiles `src` one level deeper), named `@solqrypt/sdk`. A package.json that
 * exists but cannot be read safely stops the search (fail closed); one of another package is
 * skipped, as before.
 */
export function locateSdk(environment: VerifiedLoadEnvironment): SdkLocation {
  let directory = environment.moduleDirectory;
  for (let level = 0; level < 3; level += 1) {
    directory = environment.path.dirname(directory);
    const candidate = environment.path.join(directory, 'package.json');
    let bytes: Uint8Array | undefined;
    try {
      bytes = readRegularFileOnce(environment, candidate, {
        label: 'package.json',
        maxBytes: MAX_PACKAGE_JSON_BYTES,
        keepBytes: true,
      }).bytes;
    } catch (error) {
      if (error instanceof NativeLoadFailure && error.reason === 'not-found') {
        continue;
      }
      fail(
        'sdk',
        `the version of this SDK could not be determined: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    const manifest = decodeJson(bytes ?? new Uint8Array(0)) as
      { name?: unknown; version?: unknown } | undefined;
    if (
      manifest?.name === '@solqrypt/sdk' &&
      typeof manifest.version === 'string' &&
      manifest.version !== ''
    ) {
      return { directory, version: manifest.version };
    }
  }
  fail('sdk', 'the version of this SDK could not be determined');
}

/** Reads and validates the SDK-owned manifest; never writes or repairs it. */
export function readSdkManifest(
  environment: VerifiedLoadEnvironment,
  sdk: SdkLocation,
): IntegrityManifest {
  const manifestPath = environment.path.join(sdk.directory, SDK_MANIFEST_FILE);
  let bytes: Uint8Array;
  try {
    bytes =
      readRegularFileOnce(environment, manifestPath, {
        label: 'native integrity manifest',
        maxBytes: MAX_MANIFEST_BYTES,
        keepBytes: true,
      }).bytes ?? new Uint8Array(0);
  } catch (error) {
    if (error instanceof NativeLoadFailure && error.reason === 'not-found') {
      fail(
        'manifest',
        `the native integrity manifest of this SDK is missing (${manifestPath}); a development checkout needs \`npm run build:node\`, and a released SDK package contains its release manifest`,
      );
    }
    fail(
      'manifest',
      `the native integrity manifest of this SDK cannot be used: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  const validation = parseManifest(bytes, { sdkVersion: sdk.version });
  if (!validation.ok) {
    fail(
      'manifest',
      `the native integrity manifest at ${manifestPath} is invalid: ${validation.problem}`,
    );
  }
  return validation.manifest;
}

function samePath(environment: VerifiedLoadEnvironment, left: string, right: string): boolean {
  return environment.host.platform === 'win32'
    ? left.toLowerCase() === right.toLowerCase()
    : left === right;
}

function canonical(environment: VerifiedLoadEnvironment, path: string, what: string): string {
  try {
    return environment.fs.realpath(path);
  } catch (error) {
    const code = errorCode(error);
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      fail('not-found', `the native addon was not found at ${path}`);
    }
    fail('source', `the ${what} ${path} could not be resolved (${code})`);
  }
}

interface ResolvedSource {
  readonly kind: DirectoryPolicy;
  readonly requested: string;
  readonly canonicalPath: string;
  readonly packageName?: string;
  readonly addonSha256?: unknown;
}

/**
 * Where the platform package's package.json is, or undefined only when the package is genuinely
 * absent: no entry of that name exists in any directory the resolver searches. An entry that
 * exists but is not a usable package (a directory without package.json or with a non-regular
 * one, a broken link, a file) throws, so that the caller refuses it and never falls back to the
 * development build or to another location (P3-F01).
 *
 * The first location that has an entry is the package, as for Node.js's resolver, except that a
 * broken link or a file there is refused instead of skipped. The resolver must then find the same
 * package.json (compared by canonical path). package.json is checked with stat before the
 * resolver reads it, because the resolver's own read is blocking and unbounded (a FIFO there
 * would block it); its size is checked against MAX_PACKAGE_JSON_BYTES there as well (P3-F03).
 * A file replaced between the checks and that read is not covered.
 */
export function locatePlatformPackageJson(
  environment: VerifiedLoadEnvironment,
  packageName: string,
): string | undefined {
  const { fs, path } = environment;
  const problem = (text: string): never => {
    throw new Error(text);
  };
  let present: string | undefined;
  for (const directory of environment.packageSearchPaths(packageName)) {
    const candidate = path.join(directory, packageName);
    let kind: EntryKind;
    try {
      kind = fs.entryKind(candidate);
    } catch (error) {
      return problem(`${candidate} could not be inspected (${errorCode(error)})`);
    }
    if (kind !== 'missing') {
      present = candidate;
      break;
    }
  }
  if (present === undefined) {
    const resolved = environment.resolvePackageJson(packageName);
    if (resolved !== undefined) {
      return problem(
        `Node.js resolves it to ${resolved}, outside the locations that were inspected`,
      );
    }
    return undefined;
  }

  let directory: string;
  try {
    directory = fs.realpath(present);
  } catch (error) {
    return problem(`${present} is a broken link or cannot be resolved (${errorCode(error)})`);
  }
  let directoryKind: EntryKind;
  try {
    directoryKind = fs.entryKind(directory);
  } catch (error) {
    return problem(`${present} could not be inspected (${errorCode(error)})`);
  }
  if (directoryKind !== 'directory') {
    return problem(`${present} is not a directory`);
  }

  const packageJson = path.join(present, 'package.json');
  let packageJsonStats: FileStats;
  try {
    packageJsonStats = fs.stat(packageJson);
  } catch (error) {
    const code = errorCode(error);
    return problem(
      code === 'ENOENT' || code === 'ENOTDIR'
        ? `${present} exists but has no package.json; reinstall the package`
        : `${packageJson} could not be inspected (${code})`,
    );
  }
  if (!packageJsonStats.isFile()) {
    return problem(`${packageJson} is not a regular file`);
  }
  // The same bound as the SDK's own read of it, checked before the resolver reads the file
  // (P3-F03). This does not bound every read Node.js's resolver makes, and a file that grows
  // after this check is still refused only by the bounded read that follows resolution.
  if (packageJsonStats.size > BigInt(MAX_PACKAGE_JSON_BYTES)) {
    return problem(
      `${packageJson} has ${String(packageJsonStats.size)} bytes, more than the ${String(MAX_PACKAGE_JSON_BYTES)} allowed`,
    );
  }

  const resolved = environment.resolvePackageJson(packageName);
  if (resolved === undefined) {
    return problem(`Node.js does not resolve it, although ${present} exists`);
  }
  let same: boolean;
  try {
    same = samePath(environment, fs.realpath(resolved), fs.realpath(packageJson));
  } catch (error) {
    return problem(`${resolved} cannot be resolved (${errorCode(error)})`);
  }
  if (!same) {
    return problem(`Node.js resolves it to ${resolved}, not to ${packageJson}`);
  }
  return resolved;
}

function resolveSource(
  environment: VerifiedLoadEnvironment,
  addonPath: string | undefined,
  sdk: SdkLocation,
  manifest: IntegrityManifest,
  readText: (path: string) => string,
): ResolvedSource {
  const { path } = environment;
  if (addonPath !== undefined) {
    // The explicit path is the only source tried; a relative path is resolved against the
    // working directory, as before.
    const requested = path.resolve(addonPath);
    return {
      kind: 'explicit',
      requested,
      canonicalPath: canonical(environment, requested, 'addonPath'),
    };
  }

  const resolution = resolveNativePackage(
    environment.host,
    {
      resolvePackageJson: (name) => locatePlatformPackageJson(environment, name),
      readText,
      exists: (file) => environment.fs.exists(file),
      siblingPath: (packageJsonPath, file) => path.join(path.dirname(packageJsonPath), file),
    },
    sdk.version,
  );
  if (resolution.status === 'found') {
    const packageDirectory = canonical(
      environment,
      path.dirname(resolution.addonPath),
      `directory of ${resolution.packageName}`,
    );
    const canonicalPath = canonical(environment, resolution.addonPath, 'addon of');
    if (!samePath(environment, path.dirname(canonicalPath), packageDirectory)) {
      fail(
        'source',
        `the addon of ${resolution.packageName} resolves to ${canonicalPath}, outside the package directory ${packageDirectory}; such a layout is refused`,
      );
    }
    return {
      kind: 'platform-package',
      requested: resolution.addonPath,
      canonicalPath,
      packageName: resolution.packageName,
      addonSha256: resolution.addonSha256,
    };
  }
  if (resolution.status === 'invalid') {
    fail(
      'metadata',
      `the native package ${resolution.packageName} is installed but unusable: ${resolution.problem}`,
    );
  }
  if (resolution.status === 'unsupported') {
    fail('unsupported-host', describeUnsupported(resolution.reason));
  }

  // Not installed. The development build is considered only with a local manifest.
  const developmentDirectory = path.join(sdk.directory, 'native');
  const developmentPath = path.join(
    developmentDirectory,
    `solqrypt-node.${environment.host.platform}-${environment.host.arch}.node`,
  );
  if (manifest.channel !== 'local') {
    fail(
      'source',
      `the native package ${resolution.packageName} is not installed; the development build at ${developmentPath} is not used with a ${manifest.channel} manifest`,
    );
  }
  if (!environment.fs.exists(developmentPath)) {
    fail(
      'source',
      `the native package ${resolution.packageName} is not installed and no development build was found at ${developmentPath}; install the platform package or build the addon with \`npm run build:node\``,
    );
  }
  const canonicalDirectory = canonical(environment, developmentDirectory, 'development directory');
  const canonicalPath = canonical(environment, developmentPath, 'development build');
  if (!samePath(environment, path.dirname(canonicalPath), canonicalDirectory)) {
    fail(
      'source',
      `the development build ${developmentPath} resolves to ${canonicalPath}, outside ${canonicalDirectory}; such a layout is refused`,
    );
  }
  return { kind: 'development', requested: developmentPath, canonicalPath };
}

function describe(manifest: IntegrityManifest, entry: IntegrityEntry): string {
  return `${manifest.channel} manifest, target ${entry.id}`;
}

/**
 * Verifies and loads the native addon. See the module comment for the order of operations.
 * `addonPath` is the caller's option, unvalidated.
 */
export function loadVerifiedNativeModule(
  environment: VerifiedLoadEnvironment,
  addonPath: unknown,
): unknown {
  // 1. The option.
  if (addonPath !== undefined && (typeof addonPath !== 'string' || addonPath === '')) {
    fail('option', 'addonPath must be a non-empty string');
  }

  // 2. The host target, also for an explicit addonPath.
  const lookup = nativeTargetFor(environment.host);
  if (lookup.status === 'unsupported') {
    fail('unsupported-host', describeUnsupported(lookup.reason));
  }
  const { target } = lookup;

  // 3, 4. The SDK and its manifest, the only source of trusted digests.
  const sdk = locateSdk(environment);
  const manifest = readSdkManifest(environment, sdk);
  const targetId = integrityTargetId(target);
  const entry = manifest.targets.find((candidate) => candidate.id === targetId);
  if (entry === undefined) {
    fail(
      'host-entry',
      `the ${manifest.channel} native integrity manifest has no entry for ${targetId}`,
    );
  }

  // 5, 6. The source, canonicalized.
  const readText = (file: string): string => {
    const { bytes } = readRegularFileOnce(environment, file, {
      label: 'package.json',
      maxBytes: MAX_PACKAGE_JSON_BYTES,
      keepBytes: true,
    });
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  };
  const source = resolveSource(environment, addonPath, sdk, manifest, readText);

  // 7. Windows: the canonical directory of the addon (D5).
  if (environment.host.platform === 'win32') {
    const directory = environment.path.dirname(source.canonicalPath);
    let entries: DirectoryEntry[];
    try {
      entries = environment.fs.readdir(directory);
    } catch (error) {
      fail(
        'directory',
        `the directory ${directory} of the native addon could not be inspected (${errorCode(error)})`,
      );
    }
    const problem = windowsDirectoryProblem(entries, source.kind);
    if (problem !== undefined) {
      fail('directory', `the directory ${directory} of the native addon is refused: ${problem}`);
    }
  }

  // 8. Type, size, digest, stability and identity of the canonical file.
  const measured = readRegularFileOnce(environment, source.canonicalPath, {
    label: 'native addon',
    maxBytes: MAX_ARTIFACT_BYTES,
    expectedSize: entry.size,
    keepBytes: false,
  });
  if (measured.sha256 !== entry.sha256) {
    fail(
      'digest',
      `the native addon at ${source.canonicalPath} does not match the ${describe(manifest, entry)}: SHA-256 ${measured.sha256}, expected ${entry.sha256}`,
    );
  }

  // 9. The platform package's own checksum: it can refuse, never authorize (D6).
  if (source.kind === 'platform-package' && source.addonSha256 !== undefined) {
    if (
      typeof source.addonSha256 !== 'string' ||
      !/^[0-9a-f]{64}$/.test(source.addonSha256) ||
      source.addonSha256 !== entry.sha256
    ) {
      fail(
        'metadata',
        `the native package ${String(source.packageName)} is inconsistent: its addonSha256 does not equal the ${describe(manifest, entry)}`,
      );
    }
  }

  // 10. Only now is native code loaded, from the verified canonical path.
  let addon: unknown;
  try {
    addon = environment.load(source.canonicalPath);
  } catch (error) {
    const code = errorCode(error);
    fail(
      'load',
      `the native addon at ${source.canonicalPath} could not be loaded${code === 'an unexpected error' ? '' : ` (${code})`}`,
    );
  }

  // 11. The version the loaded code reports.
  let reported: unknown;
  try {
    reported = (addon as { nativeVersion?: () => unknown } | null)?.nativeVersion?.();
  } catch {
    reported = undefined;
  }
  const problem = nativeVersionProblem(reported, sdk.version);
  if (problem !== undefined) {
    fail('version', `the native addon at ${source.canonicalPath} cannot be used: ${problem}`);
  }
  return addon;
}
