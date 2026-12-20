/**
 * Resolution of the per-platform native addon package. Internal, not part of the public API.
 *
 * This module is pure: it imports nothing and touches neither the file system nor the process.
 * `node.ts` supplies the host description and the I/O, so every branch can be tested with
 * fakes.
 *
 * Only a fixed table of package names is ever resolved. Nothing here reads an environment
 * variable, and the addon file name is a constant, never taken from package metadata.
 */

/** C library of a Linux host, detected explicitly (npm's `libc` field is not used). */
export type LinuxLibc = 'glibc' | 'musl' | 'unknown';

export interface NativeTarget {
  /** Name of the platform package. */
  readonly packageName: string;
  readonly platform: string;
  readonly arch: string;
  /** Suffix of the package name: the C runtime the addon was built against. */
  readonly runtime: 'gnu' | 'msvc';
}

/** The platforms that have a platform package. Everything else is unsupported. */
export const NATIVE_TARGETS: readonly NativeTarget[] = [
  {
    packageName: '@solqrypt/sdk-native-linux-x64-gnu',
    platform: 'linux',
    arch: 'x64',
    runtime: 'gnu',
  },
  {
    packageName: '@solqrypt/sdk-native-win32-x64-msvc',
    platform: 'win32',
    arch: 'x64',
    runtime: 'msvc',
  },
];

/** File name of the addon inside every platform package. */
export const NATIVE_ADDON_FILE = 'solqrypt-node.node';

export interface NativeHost {
  readonly platform: string;
  readonly arch: string;
  /** Only meaningful when `platform` is `linux`. */
  readonly libc: LinuxLibc;
}

/**
 * Classifies a Linux host from the diagnostic report of the Node.js process
 * (`process.report.getReport()`): glibc hosts report `header.glibcVersionRuntime`.
 */
export function detectLinuxLibc(report: unknown): LinuxLibc {
  if (typeof report !== 'object' || report === null) {
    return 'unknown';
  }
  const header = (report as { header?: unknown }).header;
  if (typeof header !== 'object' || header === null) {
    return 'unknown';
  }
  const version = (header as { glibcVersionRuntime?: unknown }).glibcVersionRuntime;
  if (typeof version === 'string' && version !== '') {
    return 'glibc';
  }
  // A Linux Node.js without a glibc runtime version is not a glibc build (musl).
  return 'musl';
}

export type UnsupportedReason =
  | { readonly kind: 'platform'; readonly platform: string; readonly arch: string }
  | { readonly kind: 'musl' }
  | { readonly kind: 'unknown-libc' };

export type NativeTargetLookup =
  | { readonly status: 'supported'; readonly target: NativeTarget }
  | { readonly status: 'unsupported'; readonly reason: UnsupportedReason };

export function nativeTargetFor(host: NativeHost): NativeTargetLookup {
  const target = NATIVE_TARGETS.find(
    (candidate) => candidate.platform === host.platform && candidate.arch === host.arch,
  );
  if (target === undefined) {
    return {
      status: 'unsupported',
      reason: { kind: 'platform', platform: host.platform, arch: host.arch },
    };
  }
  if (target.platform === 'linux') {
    if (host.libc === 'musl') {
      return { status: 'unsupported', reason: { kind: 'musl' } };
    }
    if (host.libc !== 'glibc') {
      return { status: 'unsupported', reason: { kind: 'unknown-libc' } };
    }
  }
  return { status: 'supported', target };
}

export function describeUnsupported(reason: UnsupportedReason): string {
  switch (reason.kind) {
    case 'musl':
      return 'Linux with musl libc is not supported by the native addon';
    case 'unknown-libc':
      return 'the C library of this Linux host could not be determined, so no native package is selected';
    case 'platform':
      return `no native package exists for ${reason.platform}-${reason.arch}`;
  }
}

/** I/O supplied by the caller. */
export interface NativeResolutionIo {
  /**
   * Returns the absolute path of `<packageName>/package.json` as Node.js resolves it from the
   * SDK, or `undefined` when the package is not installed. Any other failure must throw.
   */
  resolvePackageJson(packageName: string): string | undefined;
  /**
   * Reads a package.json. Since milestone M4.2.1b phase 3 the SDK supplies a bounded,
   * non-blocking regular-file read here; it throws for anything else.
   */
  readText(path: string): string;
  exists(path: string): boolean;
  /** Path of `file` in the directory that contains `packageJsonPath`. */
  siblingPath(packageJsonPath: string, file: string): string;
}

export type NativeResolution =
  | {
      readonly status: 'found';
      readonly addonPath: string;
      readonly packageName: string;
      /** The package's own `solqrypt.addonSha256`, unchecked; it never authorizes a file (D6). */
      readonly addonSha256: unknown;
    }
  | { readonly status: 'not-installed'; readonly packageName: string }
  | { readonly status: 'unsupported'; readonly reason: UnsupportedReason }
  | { readonly status: 'invalid'; readonly packageName: string; readonly problem: string };

interface PlatformPackageManifest {
  readonly name?: unknown;
  readonly version?: unknown;
  readonly os?: unknown;
  readonly cpu?: unknown;
  readonly solqrypt?: {
    readonly kind?: unknown;
    readonly platform?: unknown;
    readonly arch?: unknown;
    readonly sdkVersion?: unknown;
    readonly addonSha256?: unknown;
  };
}

/**
 * Compares a version reported by native code with the version of the SDK. The policy is exact
 * string equality: the SDK, its platform packages and the addon are released together, and no
 * range is accepted. Returns a description of the problem, or `undefined` when they match.
 */
export function nativeVersionProblem(actual: unknown, expected: string): string | undefined {
  if (typeof actual !== 'string' || actual === '') {
    return 'the native addon did not report a version';
  }
  if (actual !== expected) {
    return `the native addon is version ${actual}, but this SDK is version ${expected}`;
  }
  return undefined;
}

function isSingle(value: unknown, expected: string): boolean {
  return Array.isArray(value) && value.length === 1 && value[0] === expected;
}

/**
 * Finds the installed platform package for `host` and checks that it really is the package it
 * claims to be: name, `os`, `cpu` and the SolQrypt marker must all match the expected target,
 * its `version` and `solqrypt.sdkVersion` must both equal `sdkVersion` exactly, and the addon
 * file must exist next to its `package.json`.
 */
export function resolveNativePackage(
  host: NativeHost,
  io: NativeResolutionIo,
  sdkVersion: string,
): NativeResolution {
  const lookup = nativeTargetFor(host);
  if (lookup.status === 'unsupported') {
    return lookup;
  }
  const { target } = lookup;

  let packageJsonPath: string | undefined;
  try {
    packageJsonPath = io.resolvePackageJson(target.packageName);
  } catch (error) {
    // Only the first line: Node.js's resolver errors append the require stack.
    const detail = (error instanceof Error ? error.message : String(error)).split('\n')[0];
    return {
      status: 'invalid',
      packageName: target.packageName,
      problem: `the package could not be resolved: ${detail ?? ''}`,
    };
  }
  if (packageJsonPath === undefined) {
    return { status: 'not-installed', packageName: target.packageName };
  }

  let manifest: PlatformPackageManifest;
  try {
    manifest = JSON.parse(io.readText(packageJsonPath)) as PlatformPackageManifest;
  } catch {
    return {
      status: 'invalid',
      packageName: target.packageName,
      problem: 'its package.json could not be read',
    };
  }

  const marker = manifest.solqrypt;
  const matches =
    manifest.name === target.packageName &&
    isSingle(manifest.os, target.platform) &&
    isSingle(manifest.cpu, target.arch) &&
    marker?.kind === 'native-addon' &&
    marker.platform === target.platform &&
    marker.arch === target.arch;
  if (!matches) {
    return {
      status: 'invalid',
      packageName: target.packageName,
      problem: 'its metadata does not describe this platform',
    };
  }

  if (manifest.version !== sdkVersion || marker.sdkVersion !== sdkVersion) {
    const found = typeof manifest.version === 'string' ? manifest.version : 'none';
    const declared = typeof marker.sdkVersion === 'string' ? marker.sdkVersion : 'none';
    return {
      status: 'invalid',
      packageName: target.packageName,
      problem: `its version is ${found} (built for SDK ${declared}), but this SDK is version ${sdkVersion}`,
    };
  }

  const addonPath = io.siblingPath(packageJsonPath, NATIVE_ADDON_FILE);
  if (!io.exists(addonPath)) {
    return {
      status: 'invalid',
      packageName: target.packageName,
      problem: `it does not contain ${NATIVE_ADDON_FILE}`,
    };
  }
  return {
    status: 'found',
    addonPath,
    packageName: target.packageName,
    addonSha256: marker.addonSha256,
  };
}
