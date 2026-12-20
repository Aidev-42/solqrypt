// The native targets that the SDK supports, shared by the build, the integrity manifest and the
// platform packages:
//
//   scripts/build-node-addon.mjs      pins the host build in a local manifest
//   scripts/native-manifest.mjs       generates and checks integrity manifests
//   scripts/make-platform-package.mjs makes one platform package per target
//
// The table must stay in sync with NATIVE_TARGETS in sdk/typescript/src/native/resolve.ts (a test
// compares them). It lived in scripts/make-platform-package.mjs until milestone M4.2.1b phase 2,
// which still re-exports it; it was moved here so that the manifest generator and the platform
// package generator can import each other's functions without an import cycle.

/** Supported targets. Each has a binary format, checked by its leading bytes (`magic`). */
export const PLATFORM_TARGETS = [
  {
    id: 'linux-x64-gnu',
    packageName: '@solqrypt/sdk-native-linux-x64-gnu',
    platform: 'linux',
    arch: 'x64',
    runtime: 'gnu',
    magic: Buffer.from([0x7f, 0x45, 0x4c, 0x46]),
    format: 'ELF',
  },
  {
    id: 'win32-x64-msvc',
    packageName: '@solqrypt/sdk-native-win32-x64-msvc',
    platform: 'win32',
    arch: 'x64',
    runtime: 'msvc',
    magic: Buffer.from('MZ'),
    format: 'PE',
  },
];

/** The file name of the addon inside a platform package. */
export const ADDON_FILE = 'solqrypt-node.node';

function hostIsGlibc(report = process.report?.getReport()) {
  const header = report?.header;
  return typeof header?.glibcVersionRuntime === 'string' && header.glibcVersionRuntime !== '';
}

/**
 * The target of the running Node.js host. Throws for every host that has no target: another
 * operating system or architecture, and Linux without glibc (musl and unknown C libraries).
 */
export function hostTargetId({
  platform = process.platform,
  arch = process.arch,
  isGlibc = hostIsGlibc,
} = {}) {
  if (platform === 'linux' && arch === 'x64') {
    if (!isGlibc()) {
      throw new Error('this Linux host does not use glibc; only glibc is supported');
    }
    return 'linux-x64-gnu';
  }
  if (platform === 'win32' && arch === 'x64') {
    return 'win32-x64-msvc';
  }
  throw new Error(`no platform package exists for ${platform}-${arch}`);
}
