/**
 * Unit tests of the platform-package resolution. The resolution logic is pure, so every branch
 * runs against fakes: no addon is loaded here.
 */
import { describe, expect, it } from 'vitest';

import {
  NATIVE_ADDON_FILE,
  NATIVE_TARGETS,
  describeUnsupported,
  detectLinuxLibc,
  nativeTargetFor,
  nativeVersionProblem,
  resolveNativePackage,
  type NativeHost,
  type NativeResolutionIo,
} from '../src/native/resolve.js';

const LINUX: NativeHost = { platform: 'linux', arch: 'x64', libc: 'glibc' };
const WINDOWS: NativeHost = { platform: 'win32', arch: 'x64', libc: 'unknown' };
const LINUX_PACKAGE = '@solqrypt/sdk-native-linux-x64-gnu';
const WINDOWS_PACKAGE = '@solqrypt/sdk-native-win32-x64-msvc';
const SDK_VERSION = '0.1.0';

function goodManifest(name: string, platform: string): Record<string, unknown> {
  return {
    name,
    version: SDK_VERSION,
    os: [platform],
    cpu: ['x64'],
    solqrypt: { kind: 'native-addon', platform, arch: 'x64', sdkVersion: SDK_VERSION },
  };
}

interface FakeOptions {
  readonly manifests?: Record<string, unknown>;
  readonly files?: readonly string[];
  readonly resolveError?: boolean;
  readonly rawManifest?: string;
}

function fakeIo(options: FakeOptions = {}): NativeResolutionIo & { readonly asked: string[] } {
  const asked: string[] = [];
  const manifests = options.manifests ?? {};
  const files = new Set(options.files ?? []);
  return {
    asked,
    resolvePackageJson(packageName) {
      asked.push(packageName);
      if (options.resolveError === true) {
        throw new Error('boom');
      }
      return packageName in manifests ? `/nm/${packageName}/package.json` : undefined;
    },
    readText(path) {
      if (options.rawManifest !== undefined) {
        return options.rawManifest;
      }
      const name = path.replace('/nm/', '').replace('/package.json', '');
      return JSON.stringify(manifests[name]);
    },
    exists: (path) => files.has(path),
    siblingPath: (packageJsonPath, file) => packageJsonPath.replace('package.json', file),
  };
}

describe('native target selection', () => {
  it('maps exactly the two supported platforms to the expected package names', () => {
    expect(NATIVE_TARGETS.map((target) => target.packageName)).toEqual([
      LINUX_PACKAGE,
      WINDOWS_PACKAGE,
    ]);
    expect(nativeTargetFor(LINUX)).toMatchObject({
      status: 'supported',
      target: { packageName: LINUX_PACKAGE, platform: 'linux', arch: 'x64' },
    });
    expect(nativeTargetFor(WINDOWS)).toMatchObject({
      status: 'supported',
      target: { packageName: WINDOWS_PACKAGE, platform: 'win32', arch: 'x64' },
    });
  });

  it('refuses Linux with musl or with an undetermined C library, explicitly', () => {
    expect(nativeTargetFor({ ...LINUX, libc: 'musl' })).toEqual({
      status: 'unsupported',
      reason: { kind: 'musl' },
    });
    expect(nativeTargetFor({ ...LINUX, libc: 'unknown' })).toEqual({
      status: 'unsupported',
      reason: { kind: 'unknown-libc' },
    });
  });

  it('refuses every other platform and architecture', () => {
    for (const host of [
      { platform: 'darwin', arch: 'arm64', libc: 'unknown' },
      { platform: 'darwin', arch: 'x64', libc: 'unknown' },
      { platform: 'linux', arch: 'arm64', libc: 'glibc' },
      { platform: 'win32', arch: 'arm64', libc: 'unknown' },
      { platform: 'win32', arch: 'ia32', libc: 'unknown' },
      { platform: 'freebsd', arch: 'x64', libc: 'unknown' },
    ] as const) {
      const lookup = nativeTargetFor(host);
      expect(lookup.status, `${host.platform}-${host.arch}`).toBe('unsupported');
      if (lookup.status === 'unsupported') {
        expect(describeUnsupported(lookup.reason)).toMatch(/no native package|musl|C library/);
      }
    }
  });
});

describe('Linux libc detection', () => {
  it('reports glibc when the diagnostic report carries a glibc runtime version', () => {
    expect(detectLinuxLibc({ header: { glibcVersionRuntime: '2.39' } })).toBe('glibc');
  });

  it('reports musl when a Linux report has no glibc runtime version', () => {
    expect(detectLinuxLibc({ header: {} })).toBe('musl');
    expect(detectLinuxLibc({ header: { glibcVersionRuntime: '' } })).toBe('musl');
  });

  it('reports unknown when there is no usable report', () => {
    expect(detectLinuxLibc(undefined)).toBe('unknown');
    expect(detectLinuxLibc(null)).toBe('unknown');
    expect(detectLinuxLibc('text')).toBe('unknown');
    expect(detectLinuxLibc({})).toBe('unknown');
  });
});

describe('platform package resolution', () => {
  it('finds the installed Linux package and its addon', () => {
    const io = fakeIo({
      manifests: { [LINUX_PACKAGE]: goodManifest(LINUX_PACKAGE, 'linux') },
      files: [`/nm/${LINUX_PACKAGE}/${NATIVE_ADDON_FILE}`],
    });
    expect(resolveNativePackage(LINUX, io, SDK_VERSION)).toEqual({
      status: 'found',
      packageName: LINUX_PACKAGE,
      addonPath: `/nm/${LINUX_PACKAGE}/${NATIVE_ADDON_FILE}`,
    });
    expect(io.asked).toEqual([LINUX_PACKAGE]);
  });

  it('finds the installed Windows package and its addon', () => {
    const io = fakeIo({
      manifests: { [WINDOWS_PACKAGE]: goodManifest(WINDOWS_PACKAGE, 'win32') },
      files: [`/nm/${WINDOWS_PACKAGE}/${NATIVE_ADDON_FILE}`],
    });
    expect(resolveNativePackage(WINDOWS, io, SDK_VERSION)).toMatchObject({
      status: 'found',
      packageName: WINDOWS_PACKAGE,
    });
  });

  it('asks only for the package of the host, never for the other platform', () => {
    const io = fakeIo();
    resolveNativePackage(WINDOWS, io, SDK_VERSION);
    expect(io.asked).toEqual([WINDOWS_PACKAGE]);
  });

  it('reports a missing package as not installed', () => {
    expect(resolveNativePackage(LINUX, fakeIo(), SDK_VERSION)).toEqual({
      status: 'not-installed',
      packageName: LINUX_PACKAGE,
    });
  });

  it('does not touch the file system for an unsupported host', () => {
    const io = fakeIo();
    expect(resolveNativePackage({ ...LINUX, libc: 'musl' }, io, SDK_VERSION).status).toBe(
      'unsupported',
    );
    expect(io.asked).toEqual([]);
  });

  it.each([
    ['another package name', { ...goodManifest(LINUX_PACKAGE, 'linux'), name: 'evil' }],
    ['the wrong os', { ...goodManifest(LINUX_PACKAGE, 'linux'), os: ['win32'] }],
    ['two operating systems', { ...goodManifest(LINUX_PACKAGE, 'linux'), os: ['linux', 'win32'] }],
    ['the wrong cpu', { ...goodManifest(LINUX_PACKAGE, 'linux'), cpu: ['arm64'] }],
    ['no SolQrypt marker', { name: LINUX_PACKAGE, os: ['linux'], cpu: ['x64'] }],
    [
      'a marker of another platform',
      {
        ...goodManifest(LINUX_PACKAGE, 'linux'),
        solqrypt: { kind: 'native-addon', platform: 'win32', arch: 'x64', sdkVersion: SDK_VERSION },
      },
    ],
    [
      'a marker of another kind',
      {
        ...goodManifest(LINUX_PACKAGE, 'linux'),
        solqrypt: { kind: 'other', platform: 'linux', arch: 'x64', sdkVersion: SDK_VERSION },
      },
    ],
  ])('rejects a package with %s', (_label, manifest) => {
    const io = fakeIo({
      manifests: { [LINUX_PACKAGE]: manifest },
      files: [`/nm/${LINUX_PACKAGE}/${NATIVE_ADDON_FILE}`],
    });
    expect(resolveNativePackage(LINUX, io, SDK_VERSION)).toMatchObject({
      status: 'invalid',
      packageName: LINUX_PACKAGE,
    });
  });

  it('rejects a package that has no addon file', () => {
    const io = fakeIo({ manifests: { [LINUX_PACKAGE]: goodManifest(LINUX_PACKAGE, 'linux') } });
    expect(resolveNativePackage(LINUX, io, SDK_VERSION)).toMatchObject({
      status: 'invalid',
      problem: expect.stringContaining(NATIVE_ADDON_FILE) as string,
    });
  });

  it('rejects unreadable metadata and resolver failures, without throwing', () => {
    expect(
      resolveNativePackage(
        LINUX,
        fakeIo({ manifests: { [LINUX_PACKAGE]: {} }, rawManifest: '{not json' }),
        SDK_VERSION,
      ).status,
    ).toBe('invalid');
    expect(resolveNativePackage(LINUX, fakeIo({ resolveError: true }), SDK_VERSION).status).toBe(
      'invalid',
    );
  });

  it('never takes the addon file name from the package metadata', () => {
    const manifest = {
      ...goodManifest(LINUX_PACKAGE, 'linux'),
      main: '../../../etc/evil.node',
      solqrypt: {
        kind: 'native-addon',
        platform: 'linux',
        arch: 'x64',
        sdkVersion: SDK_VERSION,
        addon: '../evil.node',
      },
    };
    const io = fakeIo({
      manifests: { [LINUX_PACKAGE]: manifest },
      files: [`/nm/${LINUX_PACKAGE}/${NATIVE_ADDON_FILE}`],
    });
    expect(resolveNativePackage(LINUX, io, SDK_VERSION)).toMatchObject({
      status: 'found',
      addonPath: `/nm/${LINUX_PACKAGE}/${NATIVE_ADDON_FILE}`,
    });
  });
});

describe('version consistency between the SDK and the platform package', () => {
  const files = [`/nm/${LINUX_PACKAGE}/${NATIVE_ADDON_FILE}`];

  function resolveWith(manifest: Record<string, unknown>) {
    return resolveNativePackage(
      LINUX,
      fakeIo({ manifests: { [LINUX_PACKAGE]: manifest }, files }),
      SDK_VERSION,
    );
  }

  it.each([
    ['a different package version', { version: '0.2.0' }],
    ['no package version', { version: undefined }],
    ['a non-string package version', { version: 1 }],
    ['a range instead of the exact version', { version: '^0.1.0' }],
    ['a version with a suffix', { version: '0.1.0-rc.1' }],
  ])('rejects a package with %s', (_label, override) => {
    const result = resolveWith({ ...goodManifest(LINUX_PACKAGE, 'linux'), ...override });
    expect(result).toMatchObject({
      status: 'invalid',
      packageName: LINUX_PACKAGE,
      problem: expect.stringContaining('version') as string,
    });
  });

  it.each([
    ['a different SDK version in the marker', '0.2.0'],
    ['no SDK version in the marker', undefined],
    ['a non-string SDK version in the marker', 1],
  ])('rejects a package with %s', (_label, sdkVersion) => {
    const base = goodManifest(LINUX_PACKAGE, 'linux');
    const result = resolveWith({
      ...base,
      solqrypt: { ...(base['solqrypt'] as object), sdkVersion },
    });
    expect(result).toMatchObject({ status: 'invalid', packageName: LINUX_PACKAGE });
  });

  it('checks the version against the version the caller passes', () => {
    const io = fakeIo({
      manifests: { [LINUX_PACKAGE]: goodManifest(LINUX_PACKAGE, 'linux') },
      files,
    });
    expect(resolveNativePackage(LINUX, io, SDK_VERSION).status).toBe('found');
    expect(resolveNativePackage(LINUX, io, '0.1.1').status).toBe('invalid');
  });
});

describe('version reported by the native addon', () => {
  it('accepts exactly the SDK version', () => {
    expect(nativeVersionProblem('0.1.0', '0.1.0')).toBeUndefined();
  });

  it.each([
    ['another version', '0.1.1'],
    ['a version with a prefix', 'v0.1.0'],
    ['a version with a suffix', '0.1.0 '],
    ['an empty string', ''],
    ['undefined', undefined],
    ['null', null],
    ['a number', 1],
    ['an object', { toString: () => '0.1.0' }],
  ])('rejects %s', (_label, value) => {
    expect(nativeVersionProblem(value, '0.1.0')).toEqual(expect.any(String));
  });
});
