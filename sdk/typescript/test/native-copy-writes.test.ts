/**
 * Review finding P2-F04 (milestone M4.2.1b phase 2 revision 3): a partial write must never be
 * accepted as a complete artifact copy, and a truncated copy must never receive a local manifest.
 *
 *   - Deterministic tests (every platform): copyRegularFile with an injected write function that
 *     writes less than asked, nothing, reports inconsistent counts, fails, or reports more than it
 *     wrote; the integrity lock with short and empty writes.
 *   - Linux integration: the real operating-system file-size limit (RLIMIT_FSIZE, set with the
 *     shell's `ulimit -f 1`, i.e. 1,024 bytes) in a child process, for copyRegularFile and for the
 *     whole local publication.
 *
 * All artifacts are SYNTHETIC: 4,096 bytes with an ELF x86-64 header.
 */
import { spawnSync } from 'node:child_process';
import {
  closeSync,
  existsSync,
  fstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
  writeSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { prepareFakeRepository } from './helpers/native-build-stub.js';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const SCRIPTS = join(ROOT, 'scripts');

type Write = (descriptor: number, buffer: Buffer, offset: number, length: number) => number;

interface ManifestModule {
  copyRegularFile(
    source: string,
    destination: string,
    options?: { write?: Write; fstatOutput?: (descriptor: number) => { size: bigint } },
  ): number;
  writeFully(write: Write, descriptor: number, buffer: Buffer, length: number): void;
}

interface LockModule {
  acquireIntegrityLock(options: {
    lockPath: string;
    purpose: string;
    fs?: Record<string, unknown>;
  }): () => void;
  defaultLockFs: Record<string, (...args: never[]) => unknown>;
}

let manifest: ManifestModule;
let lock: LockModule;
let workspace = '';
let source = '';
let counter = 0;

function artifact(): Buffer {
  const bytes = Buffer.alloc(4096);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = index % 251;
  }
  bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  bytes.writeUInt16LE(62, 18);
  return bytes;
}

function destination(): string {
  counter += 1;
  return join(workspace, `copy-${String(counter)}.node`);
}

/** Records output descriptors so that the test can check they were closed. */
function recordingFstat(descriptors: number[]) {
  return (descriptor: number) => {
    descriptors.push(descriptor);
    return fstatSync(descriptor, { bigint: true });
  };
}

function expectClosed(descriptors: number[]) {
  for (const descriptor of descriptors) {
    expect(() => fstatSync(descriptor)).toThrow(/EBADF/);
  }
}

beforeAll(async () => {
  manifest = (await import(
    pathToFileURL(join(SCRIPTS, 'native-manifest.mjs')).href
  )) as ManifestModule;
  lock = (await import(pathToFileURL(join(SCRIPTS, 'native-lock.mjs')).href)) as LockModule;
  workspace = mkdtempSync(join(tmpdir(), 'solqrypt-writes-'));
  source = join(workspace, 'source.node');
  writeFileSync(source, artifact());
});

afterAll(() => {
  rmSync(workspace, { recursive: true, force: true });
});

describe('copyRegularFile handles every write result (deterministic, every platform)', () => {
  it('continues short writes until every byte is written', () => {
    const target = destination();
    let calls = 0;
    const write: Write = (descriptor, buffer, offset, length) => {
      calls += 1;
      return writeSync(descriptor, buffer, offset, Math.min(length, 7));
    };
    expect(manifest.copyRegularFile(source, target, { write })).toBe(4096);
    expect(readFileSync(target)).toEqual(readFileSync(source));
    expect(calls).toBeGreaterThan(500);
  });

  it.each<[string, Write, RegExp]>([
    ['a write that makes no progress', () => 0, /inconsistent write result \(0 for/],
    ['a negative count', () => -1, /inconsistent write result \(-1 for/],
    ['a fractional count', () => 1.5, /inconsistent write result \(1\.5 for/],
    ['a count above the request', (_d, _b, _o, length) => length + 1, /inconsistent write result/],
    [
      'a write that fails (file-size limit)',
      () => {
        throw Object.assign(new Error('file too large'), { code: 'EFBIG' });
      },
      /EFBIG/,
    ],
    [
      'a write that fails after a partial write',
      (() => {
        let first = true;
        return (descriptor: number, buffer: Buffer, offset: number, length: number) => {
          if (first) {
            first = false;
            return writeSync(descriptor, buffer, offset, Math.min(length, 1024));
          }
          throw Object.assign(new Error('no space left'), { code: 'ENOSPC' });
        };
      })(),
      /ENOSPC/,
    ],
  ])('refuses %s, removes the incomplete copy and closes its descriptors', (name, write, error) => {
    const target = destination();
    const opened: number[] = [];
    const wrapped: Write = (descriptor, ...rest) => {
      opened.push(descriptor);
      return write(descriptor, ...rest);
    };
    expect(() => manifest.copyRegularFile(source, target, { write: wrapped })).toThrow(error);
    // An inconsistent result is refused at the write that produced it, never accumulated.
    expect(opened.length).toBe(name.includes('after a partial write') ? 2 : 1);
    expect(existsSync(target)).toBe(false);
    expectClosed(opened);
    expect(readFileSync(source)).toEqual(artifact());
  });

  it('refuses a write that reports more bytes than it wrote (the written size is checked)', () => {
    const target = destination();
    const seen: number[] = [];
    const write: Write = (descriptor, buffer, offset, length) => {
      writeSync(descriptor, buffer, offset, Math.min(length, 1024));
      return length;
    };
    expect(() =>
      manifest.copyRegularFile(source, target, { write, fstatOutput: recordingFstat(seen) }),
    ).toThrow(/has 1024 bytes, not 4096/);
    expect(existsSync(target)).toBe(false);
    expectClosed(seen);
  });

  it('never opens, writes or removes an existing destination', () => {
    const target = destination();
    writeFileSync(target, 'existing');
    let calls = 0;
    expect(() =>
      manifest.copyRegularFile(source, target, {
        write: () => {
          calls += 1;
          return 0;
        },
      }),
    ).toThrow(/EEXIST/);
    expect(calls).toBe(0);
    expect(readFileSync(target, 'utf8')).toBe('existing');
  });

  it('writeFully completes short writes and rejects zero progress', () => {
    const file = join(workspace, 'write-fully.bin');
    const fd = openSync(file, 'w');
    try {
      manifest.writeFully(
        (d, b, o, l) => writeSync(d, b, o, Math.min(l, 3)),
        fd,
        Buffer.from('complete content'),
        16,
      );
    } finally {
      closeSync(fd);
    }
    expect(readFileSync(file, 'utf8')).toBe('complete content');
    expect(() => {
      manifest.writeFully(() => 0, 0, Buffer.alloc(1), 1);
    }).toThrow(/inconsistent write result/);
  });
});

describe('the integrity lock writes its content completely', () => {
  it('continues short writes of the lock content', () => {
    const lockPath = join(workspace, 'short-writes.lock');
    const fs = {
      ...lock.defaultLockFs,
      writeSync: (descriptor: number, buffer: Buffer, offset: number, length: number) =>
        writeSync(descriptor, buffer, offset, Math.min(length, 5)),
    };
    const release = lock.acquireIntegrityLock({ lockPath, purpose: 'test', fs });
    expect((JSON.parse(readFileSync(lockPath, 'utf8')) as { purpose: string }).purpose).toBe(
      'test',
    );
    release();
  });

  it('refuses a lock it could not write completely, and removes it', () => {
    const lockPath = join(workspace, 'zero-writes.lock');
    const fs = { ...lock.defaultLockFs, writeSync: () => 0 };
    expect(() => lock.acquireIntegrityLock({ lockPath, purpose: 'test', fs })).toThrow(
      /cannot write the lock/,
    );
    expect(existsSync(lockPath)).toBe(false);
  });
});

/** Runs a child process under RLIMIT_FSIZE = 1,024 bytes (`ulimit -f 1`). */
function underFileSizeLimit(script: string, args: readonly string[]) {
  const file = join(workspace, `limited-${String((counter += 1))}.mjs`);
  writeFileSync(file, script);
  const quoted = [process.execPath, file, ...args].map(
    (part) => `'${part.replaceAll("'", "'\\''")}'`,
  );
  const result = spawnSync('bash', ['-c', `ulimit -f 1 && exec ${quoted.join(' ')}`], {
    encoding: 'utf8',
    timeout: 20_000,
  });
  return result;
}

describe.runIf(process.platform === 'linux')('Linux: a real file-size limit (RLIMIT_FSIZE)', () => {
  it('copyRegularFile fails with EFBIG instead of reporting a truncated copy', () => {
    const target = destination();
    const result = underFileSizeLimit(
      `import { pathToFileURL } from 'node:url';
const m = await import(pathToFileURL(process.argv[2]).href);
try { console.log(JSON.stringify({ copied: m.copyRegularFile(process.argv[3], process.argv[4]) })); }
catch (e) { console.log(JSON.stringify({ error: e.message })); }`,
      [join(SCRIPTS, 'native-manifest.mjs'), source, target],
    );
    expect(result.status, result.stderr).toBe(0);
    const outcome = JSON.parse(result.stdout) as { copied?: number; error?: string };
    expect(outcome.copied).toBeUndefined();
    expect(outcome.error).toContain('EFBIG');
    expect(existsSync(target)).toBe(false);
  });

  it('end to end: a truncated staged addon never receives a local manifest', () => {
    const root = join(workspace, 'limited-repo');
    prepareFakeRepository(root, SCRIPTS);
    const cargo = join(workspace, 'limited-cargo');
    mkdirSync(join(cargo, 'debug'), { recursive: true });
    writeFileSync(join(cargo, 'debug', 'libsolqrypt_node.so'), artifact());
    const result = underFileSizeLimit(
      `import { pathToFileURL } from 'node:url';
const [script, root, cargo] = process.argv.slice(2);
const pub = await import(pathToFileURL(script).href);
try {
  pub.runNativeBuild({ root, profile: 'debug', platform: 'linux', arch: 'x64',
    hostTarget: () => 'linux-x64-gnu', readHostTriple: () => 'none', compilerOverridden: () => false,
    plan: () => [], requireStrip: () => 'stub', runStrip: () => {}, runCargo: () => {},
    cargoTargetDirectory: () => cargo, log: () => {} });
  console.log(JSON.stringify({ ok: true }));
} catch (e) { console.log(JSON.stringify({ ok: false, kind: e.constructor.name, message: e.message })); }`,
      [join(root, 'scripts', 'native-publication.mjs'), root, cargo],
    );
    expect(result.status, result.stderr).toBe(0);
    const outcome = JSON.parse(result.stdout) as { ok: boolean; kind?: string; message?: string };
    expect(outcome.ok).toBe(false);
    expect(outcome.kind).toBe('BuildAttemptFailure');
    expect(outcome.message).toContain('EFBIG');
    const sdk = join(root, 'sdk', 'typescript');
    expect(existsSync(join(sdk, 'native-integrity.json'))).toBe(false);
    expect(existsSync(join(sdk, 'native')) ? readdirSync(join(sdk, 'native')) : []).toEqual([]);
    expect(existsSync(join(root, 'target', 'solqrypt-native-integrity.lock'))).toBe(false);
  });
});
