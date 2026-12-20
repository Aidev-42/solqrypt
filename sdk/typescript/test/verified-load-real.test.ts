/**
 * Verified native loading with real files (milestone M4.2.1b phase 3).
 *
 *  - The genuine development addon built by `npm run build:node` (pinned by the working copy's
 *    local manifest) is copied into temporary directories and loaded through the public
 *    `loadNodeBackend({ addonPath })`: plain, relative, through a symbolic link, and on Windows
 *    next to unrelated files. Copies that are modified or truncated are refused and are never
 *    loaded: the test checks that they do not appear among the process's shared objects.
 *  - Real FIFOs (POSIX only), in child processes with a timeout, against a fake SDK on disk that
 *    uses the production environment (native/node-environment.ts) with a loader that refuses to
 *    load anything.
 *
 * No tampered or unknown binary is ever loaded on purpose.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { loadNodeBackend } from '../src/node.js';
import { compiledSdkProblems } from './helpers/compiled-sdk.js';
import { runTsChild, sourceUrl } from './helpers/ts-child.js';

const SDK = fileURLToPath(new URL('../', import.meta.url));
const GENUINE = join(SDK, 'native', `solqrypt-node.${process.platform}-${process.arch}.node`);

let workspace = '';
let counter = 0;

function directory(): string {
  counter += 1;
  const path = join(workspace, `case-${String(counter)}`);
  mkdirSync(path, { recursive: true });
  return path;
}

function loadedSharedObjects(): string[] {
  const report = process.report.getReport() as { sharedObjects?: string[] };
  return (report.sharedObjects ?? []).map((path) => path.replace(/^\\\\\?\\/, '').toLowerCase());
}

function expectNeverLoaded(path: string) {
  expect(loadedSharedObjects()).not.toContain(path.toLowerCase());
}

beforeAll(() => {
  workspace = mkdtempSync(join(tmpdir(), 'solqrypt-verified-'));
  // The genuine addon must be readable and pinned; a missing build is a failure, not a skip.
  readFileSync(GENUINE);
});

afterAll(() => {
  rmSync(workspace, { recursive: true, force: true, maxRetries: 3 });
});

// Windows may keep a loaded .node image locked until the process exits. Vitest owns the
// workspace and removes it only after the child has exited. Both loads in the replacement
// scenario must run in the same child so that the original module is still cached.
const WINDOWS_LOAD = `
import assert from 'node:assert/strict';
import { readFileSync, renameSync, writeFileSync } from 'node:fs';
const [sdkUrl, addonPath, scenario] = process.argv.slice(2);
const { loadNodeBackend } = await import(sdkUrl);
const backend = await loadNodeBackend({ addonPath });
assert.equal(backend.runtime, 'node-native');
let outcome = 'passed';
if (scenario === 'sign') {
  const scheme = await backend.signatureScheme('ML-DSA-65');
  const pair = await scheme.generateKeyPair();
  try {
    const message = new TextEncoder().encode('verified load');
    const signature = await scheme.sign(pair.privateKey, message);
    assert.equal(await scheme.verify(pair.publicKey, message, signature), undefined);
  } finally {
    pair.privateKey.destroy();
  }
} else if (scenario === 'replace') {
  const bytes = readFileSync(addonPath);
  bytes[100] ^= 1;
  const next = addonPath + '.next';
  writeFileSync(next, bytes);
  try {
    renameSync(next, addonPath);
  } catch (error) {
    if (process.platform !== 'win32' || !['EPERM', 'EACCES', 'EBUSY'].includes(error.code)) {
      throw error;
    }
    outcome = 'replacement-blocked';
  }
  if (outcome === 'passed') {
    await assert.rejects(loadNodeBackend({ addonPath }), {
      code: 'RUNTIME_UNAVAILABLE',
      message: /does not match the local manifest/,
    });
  }
} else {
  assert.equal(scenario, 'load');
}
console.log(outcome);
`;

function windowsLoad(addonPath: string, scenario: 'load' | 'sign' | 'replace' = 'load'): boolean {
  // The child runs the compiled SDK: it must not be missing or older than the sources.
  expect(
    compiledSdkProblems(fileURLToPath(new URL('../src', import.meta.url)), join(SDK, 'dist')),
    'dist/ does not match src/: run `npm run build` before `npm test`',
  ).toEqual([]);
  const result = runTsChild(workspace, 'windows-load', WINDOWS_LOAD, [
    sourceUrl('../dist/node.js'),
    addonPath,
    scenario,
  ]);
  expect(result.timedOut, 'the Windows load child blocked').toBe(false);
  expect(result.status, result.stderr).toBe(0);
  const outcome = result.stdout.trim();
  if (scenario === 'replace' && outcome === 'replacement-blocked') {
    return false;
  }
  expect(outcome).toBe('passed');
  return true;
}

describe('genuine addon, real files', () => {
  it('loads a verified copy from an explicit path and signs with ML-DSA-65', async () => {
    const addon = join(directory(), 'app.node');
    copyFileSync(GENUINE, addon);
    if (process.platform === 'win32') {
      windowsLoad(addon, 'sign');
      return;
    }
    const backend = await loadNodeBackend({ addonPath: addon });
    expect(backend.runtime).toBe('node-native');
    const scheme = await backend.signatureScheme('ML-DSA-65');
    const pair = await scheme.generateKeyPair();
    const message = new TextEncoder().encode('verified load');
    const signature = await scheme.sign(pair.privateKey, message);
    await expect(scheme.verify(pair.publicKey, message, signature)).resolves.toBeUndefined();
    pair.privateKey.destroy();
  });

  it('resolves a relative path against the working directory', async () => {
    const addon = join(directory(), 'relative.node');
    copyFileSync(GENUINE, addon);
    if (process.platform === 'win32') {
      windowsLoad(relative(process.cwd(), addon));
      return;
    }
    const backend = await loadNodeBackend({ addonPath: relative(process.cwd(), addon) });
    expect(backend.runtime).toBe('node-native');
  });

  it('loads through a symbolic link by its canonical path (skipped where links cannot be made)', async (context) => {
    const target = join(directory(), 'target.node');
    copyFileSync(GENUINE, target);
    const link = join(directory(), 'link.node');
    try {
      symlinkSync(target, link, 'file');
    } catch (error) {
      if (['EPERM', 'EACCES'].includes((error as NodeJS.ErrnoException).code ?? '')) {
        context.skip();
      }
      throw error;
    }
    if (process.platform === 'win32') {
      windowsLoad(link);
      return;
    }
    const backend = await loadNodeBackend({ addonPath: link });
    expect(backend.runtime).toBe('node-native');
  });

  it('refuses a copy modified at the same size, and never loads it', async () => {
    const addon = join(directory(), 'modified.node');
    const bytes = readFileSync(GENUINE);
    bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 0x01;
    writeFileSync(addon, bytes);
    await expect(loadNodeBackend({ addonPath: addon })).rejects.toMatchObject({
      code: 'RUNTIME_UNAVAILABLE',
      message: expect.stringMatching(
        /does not match the local manifest, target .*: SHA-256 [0-9a-f]{64}, expected [0-9a-f]{64}/,
      ) as unknown,
    });
    expectNeverLoaded(addon);
  });

  it('refuses truncated and extended copies before reading them', async () => {
    const genuine = readFileSync(GENUINE);
    for (const bytes of [genuine.subarray(0, 4096), Buffer.concat([genuine, Buffer.from([0])])]) {
      const addon = join(directory(), 'resized.node');
      writeFileSync(addon, bytes);
      await expect(loadNodeBackend({ addonPath: addon })).rejects.toMatchObject({
        code: 'RUNTIME_UNAVAILABLE',
        message: expect.stringContaining(
          `has ${String(bytes.length)} bytes, but ${String(genuine.length)} are expected`,
        ) as unknown,
      });
      expectNeverLoaded(addon);
    }
  });

  it('verifies again on every call: a replaced file is refused after an earlier successful load', async (context) => {
    const addon = join(directory(), 'replaced.node');
    copyFileSync(GENUINE, addon);
    if (process.platform === 'win32') {
      if (!windowsLoad(addon, 'replace')) {
        context.skip();
      }
      return;
    }
    await loadNodeBackend({ addonPath: addon });
    const tampered = readFileSync(GENUINE);
    tampered[100] = (tampered[100] ?? 0) ^ 0x01;
    const next = `${addon}.next`;
    writeFileSync(next, tampered);
    // A new file replaces the path; the mapped original is not modified.
    renameSync(next, addon);
    await expect(loadNodeBackend({ addonPath: addon })).rejects.toMatchObject({
      code: 'RUNTIME_UNAVAILABLE',
      message: expect.stringContaining('does not match the local manifest') as unknown,
    });
  });

  it('a DLL next to the addon: refused on Windows (D5), not a factor on Linux', async () => {
    const folder = directory();
    const addon = join(folder, 'app.node');
    copyFileSync(GENUINE, addon);
    writeFileSync(join(folder, 'VCRUNTIME140.dll'), 'not a real DLL');
    if (process.platform === 'win32') {
      await expect(loadNodeBackend({ addonPath: addon })).rejects.toMatchObject({
        code: 'RUNTIME_UNAVAILABLE',
        message: expect.stringContaining('it contains VCRUNTIME140.dll') as unknown,
      });
    } else {
      await expect(loadNodeBackend({ addonPath: addon })).resolves.toMatchObject({
        runtime: 'node-native',
      });
    }
  });

  it('unrelated non-DLL files next to an explicit addonPath are allowed on every platform', async () => {
    const folder = directory();
    const addon = join(folder, 'app.node');
    copyFileSync(GENUINE, addon);
    writeFileSync(join(folder, 'app.exe'), 'x');
    writeFileSync(join(folder, 'settings.json'), '{}');
    mkdirSync(join(folder, 'resources'));
    if (process.platform === 'win32') {
      windowsLoad(addon);
      return;
    }
    await expect(loadNodeBackend({ addonPath: addon })).resolves.toMatchObject({
      runtime: 'node-native',
    });
  });
});

/** A fake SDK on disk: package.json, a local manifest pinning `pinned`, and its directories. */
function fakeSdk(pinned: Buffer): string {
  const root = directory();
  const sdk = join(root, 'sdk');
  mkdirSync(join(sdk, 'dist'), { recursive: true });
  mkdirSync(join(sdk, 'native'), { recursive: true });
  writeFileSync(
    join(sdk, 'package.json'),
    JSON.stringify({ name: '@solqrypt/sdk', version: '0.1.0' }),
  );
  const sha256 = createHash('sha256').update(pinned).digest('hex');
  writeFileSync(
    join(sdk, 'native-integrity.json'),
    `${JSON.stringify(
      {
        schema: 'solqrypt-native-integrity/1',
        sdkVersion: '0.1.0',
        channel: 'local',
        algorithm: 'sha256',
        targets: [
          {
            id: 'linux-x64-gnu',
            packageName: '@solqrypt/sdk-native-linux-x64-gnu',
            file: 'solqrypt-node.node',
            size: pinned.length,
            sha256,
          },
        ],
      },
      null,
      2,
    )}\n`,
  );
  return sdk;
}

const CHILD = `
import { pathToFileURL } from 'node:url';
const [environmentUrl, verifiedUrl, sdk, addonPath] = process.argv.slice(2);
const { createNodeEnvironment } = await import(environmentUrl);
const { loadVerifiedNativeModule } = await import(verifiedUrl);
const environment = createNodeEnvironment(pathToFileURL(sdk + '/dist/node.js').href);
let loads = 0;
let loaded = null;
let resolverCalls = 0;
const resolvePackageJson = environment.resolvePackageJson;
environment.resolvePackageJson = (name) => { resolverCalls += 1; return resolvePackageJson(name); };
environment.load = (path) => { loads += 1; loaded = path; throw new Error('must not be reached'); };
try {
  loadVerifiedNativeModule(environment, addonPath === '-' ? undefined : addonPath);
  console.log(JSON.stringify({ accepted: true, loads, loaded, resolverCalls }));
} catch (error) {
  console.log(JSON.stringify({ accepted: false, reason: error.reason, message: error.message, loads, loaded, resolverCalls }));
}
`;

function mkfifo(path: string) {
  expect(spawnSync('mkfifo', [path]).status, 'mkfifo is required on POSIX hosts').toBe(0);
}

function childLoad(sdk: string, addonPath = '-') {
  const result = runTsChild(workspace, `fifo-${String((counter += 1))}`, CHILD, [
    sourceUrl('native/node-environment.ts'),
    sourceUrl('native/verified-load.ts'),
    sdk,
    addonPath,
  ]);
  expect(result.timedOut, 'the child process blocked').toBe(false);
  expect(result.status, result.stderr).toBe(0);
  return JSON.parse(result.stdout) as {
    accepted: boolean;
    reason?: string;
    message?: string;
    loads: number;
    loaded: string | null;
    resolverCalls: number;
  };
}

describe.runIf(process.platform === 'linux' && process.arch === 'x64')(
  'real FIFOs in child processes with a timeout (Linux x64; Windows has no FIFOs)',
  () => {
    it('a FIFO as the explicit addonPath', () => {
      const sdk = fakeSdk(Buffer.from('pinned'));
      const fifo = join(sdk, '..', 'addon.fifo');
      mkfifo(fifo);
      expect(childLoad(sdk, fifo)).toMatchObject({
        accepted: false,
        reason: 'not-regular',
        loads: 0,
      });
    });

    it('a FIFO as the SDK manifest', () => {
      const sdk = fakeSdk(Buffer.from('pinned'));
      rmSync(join(sdk, 'native-integrity.json'));
      mkfifo(join(sdk, 'native-integrity.json'));
      const outcome = childLoad(sdk);
      expect(outcome).toMatchObject({ accepted: false, reason: 'manifest', loads: 0 });
      expect(outcome.message).toContain('not a regular file');
    });

    it("a FIFO as the SDK's package.json", () => {
      const sdk = fakeSdk(Buffer.from('pinned'));
      rmSync(join(sdk, 'package.json'));
      mkfifo(join(sdk, 'package.json'));
      expect(childLoad(sdk)).toMatchObject({ accepted: false, reason: 'sdk', loads: 0 });
    });

    it("a FIFO as a platform package's package.json (checked before Node.js's resolver reads it)", () => {
      const sdk = fakeSdk(Buffer.from('pinned'));
      const packageDirectory = join(sdk, 'node_modules', '@solqrypt', 'sdk-native-linux-x64-gnu');
      mkdirSync(packageDirectory, { recursive: true });
      mkfifo(join(packageDirectory, 'package.json'));
      const outcome = childLoad(sdk);
      expect(outcome).toMatchObject({ accepted: false, reason: 'metadata', loads: 0 });
      expect(outcome.message).toContain('could not be resolved');
    });

    it('a FIFO as the development build', () => {
      const sdk = fakeSdk(Buffer.from('pinned'));
      mkfifo(join(sdk, 'native', 'solqrypt-node.linux-x64.node'));
      expect(childLoad(sdk)).toMatchObject({ accepted: false, reason: 'not-regular', loads: 0 });
    });

    it('a manifest above the bound, read from disk, is refused', () => {
      const sdk = fakeSdk(Buffer.from('pinned'));
      writeFileSync(join(sdk, 'native-integrity.json'), Buffer.alloc(16_385, 0x20));
      const outcome = childLoad(sdk);
      expect(outcome).toMatchObject({ accepted: false, reason: 'manifest', loads: 0 });
      expect(outcome.message).toContain('larger than 16384 bytes');
    });

    it('control: the same fake SDK with a regular pinned development build reaches the loader', () => {
      const pinned = Buffer.from('pinned development build');
      const sdk = fakeSdk(pinned);
      writeFileSync(join(sdk, 'native', 'solqrypt-node.linux-x64.node'), pinned);
      const outcome = childLoad(sdk);
      // The loader is the refusing stub: reaching it proves every check passed.
      expect(outcome).toMatchObject({ accepted: false, reason: 'load', loads: 1 });
    });
  },
);

/** A platform package for the fake SDK; `files` chooses which of its files are written. */
function platformPackage(directory: string, pinned: Buffer, files: readonly string[]) {
  mkdirSync(directory, { recursive: true });
  const contents: Record<string, Buffer | string> = {
    'package.json': JSON.stringify({
      name: '@solqrypt/sdk-native-linux-x64-gnu',
      version: '0.1.0',
      os: ['linux'],
      cpu: ['x64'],
      solqrypt: { kind: 'native-addon', platform: 'linux', arch: 'x64', sdkVersion: '0.1.0' },
    }),
    'solqrypt-node.node': pinned,
    LICENSE: 'MIT',
    'README.md': 'readme',
  };
  for (const name of files) {
    writeFileSync(join(directory, name), contents[name] ?? '');
  }
}

describe.runIf(process.platform === 'linux' && process.arch === 'x64')(
  'P3-F01 on a real file system: only a genuinely absent platform package allows the development fallback',
  () => {
    const pinned = Buffer.from('pinned addon bytes');
    const PACKAGE = join('node_modules', '@solqrypt', 'sdk-native-linux-x64-gnu');
    const ALL = ['package.json', 'solqrypt-node.node', 'LICENSE', 'README.md'];

    function sdkWithDevelopmentBuild(): string {
      const sdk = fakeSdk(pinned);
      writeFileSync(join(sdk, 'native', 'solqrypt-node.linux-x64.node'), pinned);
      return sdk;
    }

    it('a package directory with the addon but no package.json is refused, loader not reached', () => {
      const sdk = sdkWithDevelopmentBuild();
      platformPackage(join(sdk, PACKAGE), pinned, ['solqrypt-node.node', 'LICENSE', 'README.md']);
      const outcome = childLoad(sdk);
      expect(outcome).toMatchObject({ accepted: false, reason: 'metadata', loads: 0 });
      expect(outcome.message).toContain('exists but has no package.json');
    });

    it('an empty package directory is refused', () => {
      const sdk = sdkWithDevelopmentBuild();
      mkdirSync(join(sdk, PACKAGE), { recursive: true });
      expect(childLoad(sdk)).toMatchObject({ accepted: false, reason: 'metadata', loads: 0 });
    });

    it('a broken directory link at the package location is refused', () => {
      const sdk = sdkWithDevelopmentBuild();
      mkdirSync(join(sdk, 'node_modules', '@solqrypt'), { recursive: true });
      symlinkSync(join(sdk, 'gone'), join(sdk, PACKAGE), 'dir');
      const outcome = childLoad(sdk);
      expect(outcome).toMatchObject({ accepted: false, reason: 'metadata', loads: 0 });
      expect(outcome.message).toContain('is a broken link');
    });

    it('control: no package at all selects the development build', () => {
      const sdk = sdkWithDevelopmentBuild();
      mkdirSync(join(sdk, 'node_modules', '@solqrypt', 'sdk'), { recursive: true });
      const outcome = childLoad(sdk);
      expect(outcome).toMatchObject({ reason: 'load', loads: 1 });
      expect(outcome.loaded).toBe(join(sdk, 'native', 'solqrypt-node.linux-x64.node'));
    });

    it.each([
      ['exactly 65,536 bytes', 65_536],
      ['65,537 bytes', 65_537],
      ['16 MiB', 16 * 1024 * 1024],
    ])('P3-F03: a platform package.json of %s', (_name, size) => {
      const sdk = sdkWithDevelopmentBuild();
      platformPackage(join(sdk, PACKAGE), pinned, ALL);
      const packageJson = join(sdk, PACKAGE, 'package.json');
      const text = readFileSync(packageJson, 'utf8');
      writeFileSync(packageJson, text + ' '.repeat(size - text.length));
      const outcome = childLoad(sdk);
      if (size <= 65_536) {
        expect(outcome).toMatchObject({ reason: 'load', loads: 1, resolverCalls: 1 });
        expect(outcome.loaded).toBe(join(sdk, PACKAGE, 'solqrypt-node.node'));
      } else {
        // Refused before Node.js's resolver; no development fallback.
        expect(outcome).toMatchObject({
          accepted: false,
          reason: 'metadata',
          loads: 0,
          resolverCalls: 0,
        });
        expect(outcome.message).toContain(`has ${String(size)} bytes, more than the 65536 allowed`);
      }
    });

    it('control: a complete npm-style package is selected', () => {
      const sdk = sdkWithDevelopmentBuild();
      platformPackage(join(sdk, PACKAGE), pinned, ALL);
      const outcome = childLoad(sdk);
      expect(outcome).toMatchObject({ reason: 'load', loads: 1 });
      expect(outcome.loaded).toBe(join(sdk, PACKAGE, 'solqrypt-node.node'));
    });

    it('control: a pnpm-style directory link to a complete package is selected by its real path', () => {
      const sdk = sdkWithDevelopmentBuild();
      const store = join(sdk, 'node_modules', '.pnpm', 'p@0.1.0', PACKAGE);
      platformPackage(store, pinned, ALL);
      mkdirSync(join(sdk, 'node_modules', '@solqrypt'), { recursive: true });
      symlinkSync(store, join(sdk, PACKAGE), 'dir');
      const outcome = childLoad(sdk);
      expect(outcome).toMatchObject({ reason: 'load', loads: 1 });
      expect(outcome.loaded).toBe(join(store, 'solqrypt-node.node'));
    });
  },
);
