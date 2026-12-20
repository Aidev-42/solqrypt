/**
 * Review finding P2-F02 (milestone M4.2.1b phase 2 revision 2): no script may block on, or read
 * without bound from, a FIFO or another special file where it expects a regular artifact, manifest
 * or lock file.
 *
 *   - Simulated special files (every platform): file access is injected so that the opened
 *     descriptor reports "not a regular file"; the tests check the refusal and that no read was
 *     attempted and every descriptor was closed.
 *   - Real FIFOs (POSIX hosts only; Windows has no FIFOs in the file system): each case runs in a
 *     child process with a timeout, so a regression shows as a timeout instead of hanging the test
 *     run. The fixtures are SYNTHETIC.
 */
import { spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { prepareFakeRepository } from './helpers/native-build-stub.js';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const SCRIPTS = join(ROOT, 'scripts');
const CHILD_TIMEOUT_MS = 15_000;

type Io = Record<string, (...args: never[]) => unknown>;

interface ManifestModule {
  nodeFileIo: Io;
  measureArtifact(
    path: string,
    options?: { io?: unknown; headerBytes?: number },
  ): { size: number; sha256: string; header?: Buffer };
  copyRegularFile(source: string, destination: string, options?: { io?: unknown }): number;
  buildManifest(options: {
    sdkVersion: string;
    channel: string;
    targets: { id: string; file: string }[];
  }): unknown;
  serializeManifest(manifest: unknown): string;
}

interface LockModule {
  describeExistingLock(options: { lockPath: string; fs?: unknown }): string;
}

interface PackageModule {
  createPlatformPackage(options: Record<string, unknown>): unknown;
}

let manifestModule: ManifestModule;
let lockModule: LockModule;
let packageModule: PackageModule;
let workspace = '';
let repo = '';
let releaseManifest = '';

/** File access whose descriptors for `special` report a non-regular file and refuse reads. */
function simulatedSpecial(special: string) {
  const real = manifestModule.nodeFileIo as Record<string, (...args: unknown[]) => unknown>;
  const descriptors = new Set<number>();
  const counts = { reads: 0, opened: 0, closed: 0 };
  const io = {
    ...real,
    open: (path: unknown) => {
      const descriptor = real['open']?.(path) as number;
      if (path === special) {
        descriptors.add(descriptor);
        counts.opened += 1;
      }
      return descriptor;
    },
    fstat: (descriptor: number) => {
      const stats = real['fstat']?.(descriptor) as { isFile: () => boolean };
      if (descriptors.has(descriptor)) {
        return Object.assign(
          Object.create(Object.getPrototypeOf(stats) as object) as object,
          stats,
          {
            isFile: () => false,
          },
        );
      }
      return stats;
    },
    read: (descriptor: number, ...rest: unknown[]) => {
      if (descriptors.has(descriptor)) {
        counts.reads += 1;
        throw new Error('a special file must not be read');
      }
      return real['read']?.(descriptor, ...rest);
    },
    close: (descriptor: number) => {
      if (descriptors.has(descriptor)) {
        counts.closed += 1;
      }
      return real['close']?.(descriptor);
    },
  };
  return { io, counts };
}

beforeAll(async () => {
  manifestModule = (await import(
    pathToFileURL(join(SCRIPTS, 'native-manifest.mjs')).href
  )) as ManifestModule;
  lockModule = (await import(pathToFileURL(join(SCRIPTS, 'native-lock.mjs')).href)) as LockModule;
  packageModule = (await import(
    pathToFileURL(join(SCRIPTS, 'make-platform-package.mjs')).href
  )) as PackageModule;
  workspace = mkdtempSync(join(tmpdir(), 'solqrypt-special-'));
  repo = join(workspace, 'repo');
  prepareFakeRepository(repo, SCRIPTS, [
    'make-platform-package.mjs',
    'check-package-artifacts.mjs',
    'pe-imports.mjs',
  ]);
  writeFileSync(join(repo, 'LICENSE'), 'MIT License (fixture)\n');
  const linux = join(workspace, 'linux.node');
  const windows = join(workspace, 'win.node');
  writeFileSync(linux, '\u007fELF synthetic fixture');
  writeFileSync(windows, 'MZ synthetic fixture');
  releaseManifest = join(workspace, 'release.json');
  writeFileSync(
    releaseManifest,
    manifestModule.serializeManifest(
      manifestModule.buildManifest({
        sdkVersion: '0.1.0',
        channel: 'release',
        targets: [
          { id: 'linux-x64-gnu', file: linux },
          { id: 'win32-x64-msvc', file: windows },
        ],
      }),
    ),
  );
});

afterAll(() => {
  rmSync(workspace, { recursive: true, force: true });
});

describe('simulated special files (every platform)', () => {
  it('measuring an artifact with header bytes refuses before reading and closes the descriptor', () => {
    const file = join(workspace, 'simulated.node');
    writeFileSync(file, '\u007fELF content');
    const { io, counts } = simulatedSpecial(file);
    expect(() => manifestModule.measureArtifact(file, { io, headerBytes: 4 })).toThrow(
      /is not a regular file/,
    );
    expect(counts).toEqual({ reads: 0, opened: 1, closed: 1 });
  });

  it('copyRegularFile refuses before reading and creates no destination', () => {
    const file = join(workspace, 'simulated-copy.node');
    writeFileSync(file, '\u007fELF content');
    const destination = join(workspace, 'simulated-copy-out.node');
    const { io, counts } = simulatedSpecial(file);
    expect(() => manifestModule.copyRegularFile(file, destination, { io })).toThrow(
      /is not a regular file/,
    );
    expect(counts).toEqual({ reads: 0, opened: 1, closed: 1 });
    expect(existsSync(destination)).toBe(false);
  });

  it('copyRegularFile never replaces an existing destination', () => {
    const file = join(workspace, 'copy-source.node');
    writeFileSync(file, '\u007fELF content');
    const destination = join(workspace, 'copy-existing.node');
    writeFileSync(destination, 'existing');
    expect(() => manifestModule.copyRegularFile(file, destination)).toThrow(/EEXIST/);
    expect(readFileSync(destination, 'utf8')).toBe('existing');
  });

  it('the platform package generator refuses a special addon before writing anything', () => {
    const file = join(workspace, 'simulated-addon.node');
    writeFileSync(file, '\u007fELF content');
    const { io, counts } = simulatedSpecial(file);
    const untouchable = () => {
      throw new Error('must not be reached');
    };
    expect(() =>
      packageModule.createPlatformPackage({
        targetId: 'linux-x64-gnu',
        addon: file,
        outDirectory: join(workspace, 'simulated-out'),
        manifestPath: releaseManifest,
        io,
        fs: {
          copyArtifact: untouchable,
          mkdirSync: untouchable,
          mkdtempSync: untouchable,
          renameSync: untouchable,
          rmSync: untouchable,
          rmdirSync: untouchable,
        },
      }),
    ).toThrow(/is not a regular file/);
    expect(counts.reads).toBe(0);
    expect(counts.closed).toBe(counts.opened);
  });

  it('a lock path that is not a regular file is described without being read', () => {
    const lock = join(workspace, 'simulated.lock');
    writeFileSync(lock, '{"pid":1}\n');
    let reads = 0;
    const description = lockModule.describeExistingLock({
      lockPath: lock,
      fs: {
        openSync: () => 99,
        fstatSync: () => ({ isFile: () => false, size: 0 }),
        readSync: () => {
          reads += 1;
          return 0;
        },
        closeSync: () => undefined,
      },
    });
    expect(description).toContain('not a regular file');
    expect(reads).toBe(0);
  });

  it('a lock file larger than the bound is not parsed', () => {
    const lock = join(workspace, 'large.lock');
    writeFileSync(lock, `${JSON.stringify({ pid: 1 })}${' '.repeat(8192)}`);
    expect(lockModule.describeExistingLock({ lockPath: lock })).toContain('larger than expected');
  });
});

/** Runs `source` (an ES module) in a child process with a timeout. */
function child(name: string, source: string, args: readonly string[] = []) {
  const file = join(workspace, `${name}.mjs`);
  writeFileSync(file, source);
  const result = spawnSync(process.execPath, [file, ...args], {
    encoding: 'utf8',
    timeout: CHILD_TIMEOUT_MS,
  });
  return {
    timedOut: (result.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT',
    status: result.status,
    stdout: result.stdout,
    stderr: result.stderr,
  };
}

function fifo(name: string): string {
  const path = join(workspace, name);
  const made = spawnSync('mkfifo', [path]);
  expect(made.status, 'mkfifo is required on POSIX hosts').toBe(0);
  return path;
}

describe.skipIf(process.platform === 'win32')(
  'real FIFOs (POSIX), each in a child process with a timeout',
  () => {
    it('make-platform-package refuses a FIFO addon without blocking', () => {
      const addon = fifo('addon.fifo');
      const out = join(workspace, 'fifo-out');
      const script = join(repo, 'scripts', 'make-platform-package.mjs');
      const result = child(
        'platform-fifo',
        `import { spawnSync } from 'node:child_process';
const r = spawnSync(process.execPath, process.argv.slice(2), { encoding: 'utf8' });
process.stdout.write(JSON.stringify({ status: r.status, stderr: r.stderr }));`,
        [
          script,
          '--target',
          'linux-x64-gnu',
          '--addon',
          addon,
          '--manifest',
          releaseManifest,
          '--out',
          out,
        ],
      );
      expect(result.timedOut).toBe(false);
      const inner = JSON.parse(result.stdout) as { status: number; stderr: string };
      expect(inner.status).toBe(1);
      expect(inner.stderr).toContain('is not a regular file');
      expect(existsSync(out) ? readdirSync(out) : []).toEqual([]);
    });

    it('the integrity lock refuses a FIFO at the lock path without blocking', () => {
      const lockDirectory = join(workspace, 'fifo-lock-root', 'target');
      mkdirSync(lockDirectory, { recursive: true });
      const lock = join(lockDirectory, 'solqrypt-native-integrity.lock');
      expect(spawnSync('mkfifo', [lock]).status).toBe(0);
      const result = child(
        'lock-fifo',
        `import { pathToFileURL } from 'node:url';
const m = await import(pathToFileURL(process.argv[2]).href);
try { m.acquireIntegrityLock({ lockPath: process.argv[3], purpose: 'test' }); console.log('acquired'); }
catch (e) { console.log('refused: ' + e.message); }`,
        [join(SCRIPTS, 'native-lock.mjs'), lock],
      );
      expect(result.timedOut).toBe(false);
      expect(result.stdout).toContain('refused: Another native build or manifest generation holds');
      expect(result.stdout).toContain('not a regular file');
    });

    it('the release packaging check refuses a FIFO in place of the WebAssembly module', () => {
      const sdk = join(workspace, 'fifo-sdk');
      mkdirSync(join(sdk, 'dist'), { recursive: true });
      mkdirSync(join(sdk, 'wasm'), { recursive: true });
      for (const file of ['index.js', 'node.js', 'wasm.js']) {
        writeFileSync(join(sdk, 'dist', file), 'export {};\n');
      }
      writeFileSync(join(sdk, 'wasm', 'solqrypt_wasm.js'), 'export {};\n');
      expect(spawnSync('mkfifo', [join(sdk, 'wasm', 'solqrypt_wasm_bg.wasm')]).status).toBe(0);
      writeFileSync(join(sdk, 'package.json'), '{"name":"@solqrypt/sdk","version":"0.1.0"}\n');
      writeFileSync(join(sdk, 'native-integrity.json'), readFileSync(releaseManifest));
      const result = child(
        'check-fifo',
        `import { spawnSync } from 'node:child_process';
const r = spawnSync(process.execPath, process.argv.slice(2), { encoding: 'utf8' });
process.stdout.write(JSON.stringify({ status: r.status, stderr: r.stderr }));`,
        [join(repo, 'scripts', 'check-package-artifacts.mjs'), sdk],
      );
      expect(result.timedOut).toBe(false);
      const inner = JSON.parse(result.stdout) as { status: number; stderr: string };
      expect(inner.status).toBe(1);
      expect(inner.stderr).toContain('solqrypt_wasm_bg.wasm');
    });

    it('copyRegularFile and measureArtifact refuse a FIFO without blocking', () => {
      const source = fifo('copy.fifo');
      const result = child(
        'copy-fifo',
        `import { pathToFileURL } from 'node:url';
const m = await import(pathToFileURL(process.argv[2]).href);
const out = [];
for (const action of [
  () => m.copyRegularFile(process.argv[3], process.argv[3] + '.out'),
  () => m.measureArtifact(process.argv[3], { headerBytes: 4 }),
]) {
  try { action(); out.push('accepted'); } catch (e) { out.push(e.message); }
}
console.log(JSON.stringify(out));`,
        [join(SCRIPTS, 'native-manifest.mjs'), source],
      );
      expect(result.timedOut).toBe(false);
      const messages = JSON.parse(result.stdout) as string[];
      expect(messages).toHaveLength(2);
      for (const text of messages) {
        expect(text).toContain('is not a regular file');
      }
      expect(existsSync(`${source}.out`)).toBe(false);
    });
  },
);
