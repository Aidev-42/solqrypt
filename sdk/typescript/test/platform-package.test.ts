/**
 * Content, metadata and integrity checks of the generated platform packages. The generator is run
 * as a command, the way a maintainer runs it, and also imported to inject a failing copy.
 *
 * The addons here are SYNTHETIC fixtures that only have the ELF or PE signature: they prove what
 * the generated metadata and the manifest checks do, not that a Windows or Linux addon loads (that
 * is covered by `npm run test:native-packages` with the real build). Since milestone M4.2.1b
 * phase 2 every package needs the SDK integrity manifest (`--manifest`); the manifests here are
 * generated from the fixtures with scripts/native-manifest.mjs.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { NATIVE_ADDON_FILE, NATIVE_TARGETS } from '../src/native/resolve.js';
import { syntheticPe } from './helpers/pe-fixture.js';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const SCRIPT = join(ROOT, 'scripts', 'make-platform-package.mjs');
const MANIFEST_SCRIPT = join(ROOT, 'scripts', 'native-manifest.mjs');
const SDK_VERSION = (
  JSON.parse(readFileSync(join(ROOT, 'sdk', 'typescript', 'package.json'), 'utf8')) as {
    version: string;
  }
).version;

interface PackageModule {
  createPlatformPackage(options: {
    targetId: string;
    addon: string;
    outDirectory: string;
    manifestPath?: string;
    release?: boolean;
    fs?: Record<string, unknown>;
  }): { directory: string; manifest: Record<string, unknown> };
}

let workspace = '';
let linuxAddon = '';
let windowsAddon = '';
let releaseManifest = '';
let localLinuxManifest = '';

function generate(args: readonly string[]): {
  status: number | null;
  stdout: string;
  stderr: string;
} {
  const result = spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8' });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function fixture(name: string, header: Buffer): string {
  const path = join(workspace, name);
  writeFileSync(path, Buffer.concat([header, Buffer.from(`synthetic fixture ${name}`)]));
  return path;
}

/** Generates a manifest with the phase 1 generator, into a new file. */
function manifestFor(name: string, channel: string, targets: readonly string[]): string {
  const out = join(workspace, name);
  const result = spawnSync(
    process.execPath,
    [
      MANIFEST_SCRIPT,
      'generate',
      '--channel',
      channel,
      ...targets.flatMap((target) => ['--target', target]),
      '--out',
      out,
    ],
    { encoding: 'utf8' },
  );
  expect(result.status, result.stderr).toBe(0);
  return out;
}

function sha256(path: string): string {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

/** Directory entries of `out` that a refused run left behind (none expected). */
function leftovers(out: string): string[] {
  return existsSync(out) ? readdirSync(out) : [];
}

/** Runs the generator for the Linux fixture target with the given manifest and options. */
function linuxPackage(out: string, manifest: string, extra: readonly string[] = []) {
  return generate([
    '--target',
    'linux-x64-gnu',
    '--addon',
    linuxAddon,
    '--manifest',
    manifest,
    ...extra,
    '--out',
    out,
  ]);
}

beforeAll(() => {
  workspace = mkdtempSync(join(tmpdir(), 'solqrypt-platform-'));
  linuxAddon = fixture('linux.node', Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
  // A SYNTHETIC PE32+ image with the approved import table (phase 3: Windows release packaging
  // checks the imports), followed by the fixture marker.
  windowsAddon = join(workspace, 'win.node');
  writeFileSync(windowsAddon, syntheticPe({ trailer: Buffer.from('synthetic fixture win.node') }));
  releaseManifest = manifestFor('release.json', 'release', [
    `linux-x64-gnu=${linuxAddon}`,
    `win32-x64-msvc=${windowsAddon}`,
  ]);
  localLinuxManifest = manifestFor('local-linux.json', 'local', [`linux-x64-gnu=${linuxAddon}`]);
});

afterAll(() => {
  rmSync(workspace, { recursive: true, force: true });
});

describe('platform package generator', () => {
  it('lists the same targets as the SDK resolution table', () => {
    const listed = JSON.parse(generate(['--list-targets']).stdout) as {
      packageName: string;
      platform: string;
      arch: string;
      runtime: string;
    }[];
    expect(
      listed.map(({ packageName, platform, arch, runtime }) => ({
        packageName,
        platform,
        arch,
        runtime,
      })),
    ).toEqual(
      NATIVE_TARGETS.map(({ packageName, platform, arch, runtime }) => ({
        packageName,
        platform,
        arch,
        runtime,
      })),
    );
  });

  it('generates a Windows x64 release package that identifies win32 and x64', () => {
    const out = join(workspace, 'out-win');
    const result = generate([
      '--target',
      'win32-x64-msvc',
      '--addon',
      windowsAddon,
      '--manifest',
      releaseManifest,
      '--release',
      '--out',
      out,
    ]);
    expect(result.status, result.stderr).toBe(0);

    const directory = join(out, 'sdk-native-win32-x64-msvc');
    expect(readdirSync(out)).toEqual(['sdk-native-win32-x64-msvc']);
    expect(readdirSync(directory).sort()).toEqual(
      ['LICENSE', 'README.md', NATIVE_ADDON_FILE, 'package.json'].sort(),
    );
    const manifest = JSON.parse(readFileSync(join(directory, 'package.json'), 'utf8')) as Record<
      string,
      unknown
    >;
    expect(manifest).toMatchObject({
      name: '@solqrypt/sdk-native-win32-x64-msvc',
      private: true,
      license: 'MIT',
      os: ['win32'],
      cpu: ['x64'],
      solqrypt: {
        kind: 'native-addon',
        platform: 'win32',
        arch: 'x64',
        runtime: 'msvc',
        addonSha256: sha256(windowsAddon),
        integrityChannel: 'release',
      },
    });
    expect(readFileSync(join(directory, NATIVE_ADDON_FILE))).toEqual(readFileSync(windowsAddon));
    expect(readFileSync(join(directory, 'README.md'), 'utf8')).not.toContain(
      'Private test package',
    );
  });

  it('generates a Linux x64 glibc package from a local manifest, marked as a private test package', () => {
    const out = join(workspace, 'out-linux');
    const result = linuxPackage(out, localLinuxManifest);
    expect(result.status, result.stderr).toBe(0);

    const directory = join(out, 'sdk-native-linux-x64-gnu');
    const manifest = JSON.parse(readFileSync(join(directory, 'package.json'), 'utf8')) as Record<
      string,
      unknown
    > & { solqrypt: { addonSha256: string; integrityChannel: string } };
    expect(manifest).toMatchObject({
      name: '@solqrypt/sdk-native-linux-x64-gnu',
      os: ['linux'],
      cpu: ['x64'],
      solqrypt: { platform: 'linux', arch: 'x64', runtime: 'gnu' },
    });
    expect('libc' in manifest).toBe(false);
    expect(manifest.solqrypt.addonSha256).toBe(sha256(linuxAddon));
    expect(manifest.solqrypt.integrityChannel).toBe('local');
    expect(readFileSync(join(directory, 'README.md'), 'utf8')).toContain('Private test package');
  });

  it('never declares install scripts, dependencies or optional dependencies', () => {
    const out = join(workspace, 'out-clean');
    expect(linuxPackage(out, releaseManifest).status).toBe(0);
    const manifest = JSON.parse(
      readFileSync(join(out, 'sdk-native-linux-x64-gnu', 'package.json'), 'utf8'),
    ) as Record<string, unknown>;
    for (const field of [
      'scripts',
      'dependencies',
      'optionalDependencies',
      'peerDependencies',
      'bin',
      'main',
      'libc',
    ]) {
      expect(field in manifest, field).toBe(false);
    }
  });

  it('refuses an addon of the wrong binary format, an unknown target and a non-empty directory', () => {
    const out = join(workspace, 'out-refuse');
    const withManifest = (target: string, addon: string) =>
      generate(['--target', target, '--addon', addon, '--manifest', releaseManifest, '--out', out]);
    expect(withManifest('linux-x64-gnu', windowsAddon).status).toBe(1);
    expect(withManifest('win32-x64-msvc', linuxAddon).status).toBe(1);
    expect(withManifest('darwin-arm64', linuxAddon).status).toBe(1);
    expect(withManifest('linux-x64-gnu', join(out, 'missing.node')).status).toBe(1);

    expect(withManifest('linux-x64-gnu', linuxAddon).status).toBe(0);
    mkdirSync(join(out, 'sdk-native-linux-x64-gnu'), { recursive: true });
    expect(withManifest('linux-x64-gnu', linuxAddon).status).toBe(1);
  });
});

describe('platform package integrity checks (phase 2)', () => {
  it('requires a manifest: the addon is never authorized without one', () => {
    const out = join(workspace, 'out-no-manifest');
    const result = generate(['--target', 'linux-x64-gnu', '--addon', linuxAddon, '--out', out]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('--manifest');
    expect(leftovers(out)).toEqual([]);
  });

  it('release packaging accepts a release manifest and refuses a local one', () => {
    const out = join(workspace, 'out-release-local');
    const refused = linuxPackage(out, localLinuxManifest, ['--release']);
    expect(refused.status).toBe(1);
    expect(refused.stderr).toContain('the manifest channel is local, but release is required');
    expect(leftovers(out)).toEqual([]);

    const accepted = linuxPackage(out, releaseManifest, ['--release']);
    expect(accepted.status, accepted.stderr).toBe(0);
  });

  it('refuses a modified addon whose size and format are unchanged, before writing anything', () => {
    const modified = join(workspace, 'modified-linux.node');
    const bytes = readFileSync(linuxAddon);
    bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 0x01;
    writeFileSync(modified, bytes);
    const out = join(workspace, 'out-modified');
    const result = generate([
      '--target',
      'linux-x64-gnu',
      '--addon',
      modified,
      '--manifest',
      releaseManifest,
      '--out',
      out,
    ]);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(
      /does not match the release manifest entry for linux-x64-gnu: SHA-256/,
    );
    expect(leftovers(out)).toEqual([]);
  });

  it('refuses an addon of another size', () => {
    const longer = join(workspace, 'longer-linux.node');
    writeFileSync(longer, Buffer.concat([readFileSync(linuxAddon), Buffer.from('x')]));
    const result = generate([
      '--target',
      'linux-x64-gnu',
      '--addon',
      longer,
      '--manifest',
      releaseManifest,
      '--out',
      join(workspace, 'out-longer'),
    ]);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/size \d+ bytes, the manifest pins \d+/);
  });

  it('validates the requested target against its own entry, not another target', () => {
    const out = join(workspace, 'out-other-target');
    // A local manifest for Linux does not authorize a Windows package.
    const missing = generate([
      '--target',
      'win32-x64-msvc',
      '--addon',
      windowsAddon,
      '--manifest',
      localLinuxManifest,
      '--out',
      out,
    ]);
    expect(missing.status).toBe(1);
    expect(missing.stderr).toContain('has no entry for target win32-x64-msvc');

    // A PE-signed file with the Linux fixture's remaining bytes matches no Windows entry.
    const crossed = join(workspace, 'crossed.node');
    writeFileSync(
      crossed,
      Buffer.concat([Buffer.from('MZ'), readFileSync(linuxAddon).subarray(4)]),
    );
    const wrongEntry = generate([
      '--target',
      'win32-x64-msvc',
      '--addon',
      crossed,
      '--manifest',
      releaseManifest,
      '--out',
      out,
    ]);
    expect(wrongEntry.status).toBe(1);
    expect(wrongEntry.stderr).toContain(
      'does not match the release manifest entry for win32-x64-msvc',
    );
    expect(leftovers(out)).toEqual([]);
  });

  const invalidManifests: [string, (text: string) => string, string][] = [
    [
      'another SDK version',
      (text) => text.replace(`"sdkVersion": "${SDK_VERSION}"`, '"sdkVersion": "9.9.9"'),
      'not for',
    ],
    ['a non-canonical form', (text) => text.replace('{\n', '{ \n'), 'canonical'],
    ['a byte-order mark', (text) => `\uFEFF${text}`, 'byte-order mark'],
    ['invalid JSON', (text) => text.slice(0, -3), 'JSON'],
    [
      'an unknown schema',
      (text) => text.replace('solqrypt-native-integrity/1', 'solqrypt-native-integrity/2'),
      'schema',
    ],
    [
      'an incomplete release target set',
      (text) => {
        const value = JSON.parse(text) as { targets: unknown[] };
        value.targets = value.targets.slice(0, 1);
        return `${JSON.stringify(value, null, 2)}\n`;
      },
      'every supported target',
    ],
  ];

  it.each(invalidManifests)('refuses a manifest with %s', (name, mutate, expected) => {
    const slug = name.replaceAll(' ', '-');
    const path = join(workspace, `bad-${slug}.json`);
    writeFileSync(path, mutate(readFileSync(releaseManifest, 'utf8')));
    const out = join(workspace, `out-bad-${slug}`);
    const result = linuxPackage(out, path);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(expected);
    expect(leftovers(out)).toEqual([]);
  });

  it('refuses a manifest larger than the bound', () => {
    const path = join(workspace, 'huge.json');
    writeFileSync(path, Buffer.alloc(16_385, 0x20));
    const result = linuxPackage(join(workspace, 'out-huge'), path);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('larger than 16384 bytes');
  });

  it('the exported generator also refuses to run without a manifest', async () => {
    const module = (await import(pathToFileURL(SCRIPT).href)) as PackageModule;
    const out = join(workspace, 'out-module-no-manifest');
    expect(() =>
      module.createPlatformPackage({
        targetId: 'linux-x64-gnu',
        addon: linuxAddon,
        outDirectory: out,
      }),
    ).toThrow(/a trusted SDK integrity manifest is required/);
    expect(leftovers(out)).toEqual([]);
  });

  it('checks the source addon before it creates any directory', async () => {
    const module = (await import(pathToFileURL(SCRIPT).href)) as PackageModule;
    const modified = join(workspace, 'modified-before-write.node');
    const bytes = readFileSync(linuxAddon);
    bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 0x01;
    writeFileSync(modified, bytes);
    const untouchable = () => {
      throw new Error('must not be reached: nothing may be written for a refused addon');
    };
    expect(() =>
      module.createPlatformPackage({
        targetId: 'linux-x64-gnu',
        addon: modified,
        outDirectory: join(workspace, 'out-before-write'),
        manifestPath: releaseManifest,
        fs: {
          copyArtifact: untouchable,
          mkdirSync: untouchable,
          mkdtempSync: untouchable,
          renameSync: untouchable,
          rmSync: untouchable,
          rmdirSync: untouchable,
        },
      }),
    ).toThrow(/does not match the release manifest entry for linux-x64-gnu: SHA-256/);
  });

  it('a truncated copy that reports success fails and leaves no package (P2-F04)', async () => {
    const module = (await import(pathToFileURL(SCRIPT).href)) as PackageModule;
    const out = join(workspace, 'out-truncated-copy');
    expect(() =>
      module.createPlatformPackage({
        targetId: 'linux-x64-gnu',
        addon: linuxAddon,
        outDirectory: out,
        manifestPath: releaseManifest,
        fs: {
          copyArtifact: (source: string, destination: string) => {
            const bytes = readFileSync(source);
            writeFileSync(destination, bytes.subarray(0, 4), { flag: 'wx' });
            return bytes.length;
          },
          mkdirSync,
          mkdtempSync,
          renameSync: () => {
            throw new Error('must not be reached');
          },
          rmSync,
          rmdirSync: () => {
            throw new Error('must not be reached');
          },
        },
      }),
    ).toThrow(/the addon copied into the package does not match the release manifest entry/);
    expect(leftovers(out)).toEqual([]);
  });

  it('measures the copy inside the package: a corrupted copy fails and leaves no package', async () => {
    const module = (await import(pathToFileURL(SCRIPT).href)) as PackageModule;
    const out = join(workspace, 'out-corrupted-copy');
    expect(() =>
      module.createPlatformPackage({
        targetId: 'linux-x64-gnu',
        addon: linuxAddon,
        outDirectory: out,
        manifestPath: releaseManifest,
        fs: {
          copyArtifact: (source: string, destination: string) => {
            copyFileSync(source, destination);
            const bytes = readFileSync(destination);
            bytes[0x10] = (bytes[0x10] ?? 0) ^ 0xff;
            writeFileSync(destination, bytes);
          },
          mkdirSync,
          mkdtempSync,
          renameSync: () => {
            throw new Error('must not be reached');
          },
          rmSync,
          rmdirSync: () => {
            throw new Error('must not be reached');
          },
        },
      }),
    ).toThrow(/the addon copied into the package does not match the release manifest entry/);
    expect(leftovers(out)).toEqual([]);
  });
});
