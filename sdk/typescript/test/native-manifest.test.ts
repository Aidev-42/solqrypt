/**
 * Tests of scripts/native-manifest.mjs, the native integrity manifest generator (milestone
 * M4.2.1b phase 1). The script is run as a command, the way a maintainer or a release job runs
 * it, and its exported functions are called directly for failure cases that a command line
 * cannot produce (a read error, a file that changes while it is read). Artifacts are small
 * synthetic files in a temporary directory: the digests are those of these files, not of any
 * real addon.
 *
 * File reading (findings P1-F01 and P1-F02 of the phase 1 review) is tested with the script's
 * real file access, wrapped so that a test can change the file at an exact point (after the size
 * was measured, during or between the reads) and count every byte read and every descriptor
 * opened and closed.
 *
 * Every manifest the generator writes is also checked with the SDK validator
 * (src/native/integrity.ts), and the two canonical serializations are compared, so the generator
 * and the SDK cannot drift apart unnoticed.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  appendFileSync,
  chmodSync,
  closeSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  truncateSync,
  utimesSync,
  writeFileSync,
  writeSync,
  type BigIntStats,
} from 'node:fs';
import { hostname, tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import {
  INTEGRITY_TARGETS,
  MANIFEST_ALGORITHM,
  MANIFEST_SCHEMA,
  MAX_ARTIFACT_BYTES,
  MAX_MANIFEST_BYTES,
  parseManifest,
  serializeManifest,
  type IntegrityManifest,
} from '../src/native/integrity.js';

interface FileIo {
  open(path: string): number;
  fstat(descriptor: number): BigIntStats;
  stat(path: string): BigIntStats;
  read(
    descriptor: number,
    buffer: Buffer,
    offset: number,
    length: number,
    position: number,
  ): number;
  close(descriptor: number): void;
}
interface ReadOptions {
  io?: FileIo;
  chunkSize?: number;
}
interface GeneratorModule {
  MANIFEST_SCHEMA: string;
  MANIFEST_ALGORITHM: string;
  MAX_MANIFEST_BYTES: number;
  MAX_ARTIFACT_BYTES: number;
  READ_CHUNK_BYTES: number;
  MANIFEST_TARGETS: { id: string; packageName: string; file: string }[];
  nodeFileIo: FileIo;
  readSdkVersion(path?: string): string;
  measureArtifact(path: string, options?: ReadOptions): { size: number; sha256: string };
  readManifestFile(path: string, options?: ReadOptions): Buffer;
  serializeManifest(manifest: IntegrityManifest): string;
}

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const SCRIPT = join(ROOT, 'scripts', 'native-manifest.mjs');
const SDK_VERSION = (
  JSON.parse(readFileSync(join(ROOT, 'sdk', 'typescript', 'package.json'), 'utf8')) as {
    version: string;
  }
).version;

let generator: GeneratorModule;
let workspace = '';
let linux = '';
let windows = '';

function run(args: readonly string[]): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: 'utf8',
    cwd: workspace,
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function artifact(name: string, content: string): string {
  const path = join(workspace, name);
  writeFileSync(path, content);
  return path;
}

const sha256 = (path: string): string =>
  createHash('sha256').update(readFileSync(path)).digest('hex');

function releaseArgs(linuxFile = linux, windowsFile = windows): string[] {
  return [
    '--channel',
    'release',
    '--target',
    `linux-x64-gnu=${linuxFile}`,
    '--target',
    `win32-x64-msvc=${windowsFile}`,
  ];
}

/** Validates generator output with the SDK validator and returns the manifest. */
function validated(text: string, channel: 'release' | 'local'): IntegrityManifest {
  const result = parseManifest(new TextEncoder().encode(text), {
    sdkVersion: SDK_VERSION,
    channel,
  });
  if (!result.ok) {
    throw new Error(`the SDK validator rejected generator output: ${result.problem}`);
  }
  expect(serializeManifest(result.manifest)).toBe(text);
  return result.manifest;
}

beforeAll(async () => {
  generator = (await import(pathToFileURL(SCRIPT).href)) as GeneratorModule;
  workspace = mkdtempSync(join(tmpdir(), 'solqrypt-manifest-'));
  linux = artifact('linux.node', 'synthetic linux addon bytes');
  windows = artifact('windows.node', 'synthetic windows addon bytes, a little longer');
});

afterAll(() => {
  rmSync(workspace, { recursive: true, force: true });
});

describe('generator and SDK validator agree', () => {
  it('use the same targets, schema, algorithm and limits', () => {
    expect(generator.MANIFEST_TARGETS).toEqual(INTEGRITY_TARGETS.map((target) => ({ ...target })));
    expect(generator.MANIFEST_SCHEMA).toBe(MANIFEST_SCHEMA);
    expect(generator.MANIFEST_ALGORITHM).toBe(MANIFEST_ALGORITHM);
    expect(generator.MAX_MANIFEST_BYTES).toBe(MAX_MANIFEST_BYTES);
    expect(generator.MAX_ARTIFACT_BYTES).toBe(MAX_ARTIFACT_BYTES);
  });

  it('serialize the same manifest to the same bytes', () => {
    const manifest: IntegrityManifest = {
      schema: MANIFEST_SCHEMA,
      sdkVersion: SDK_VERSION,
      channel: 'release',
      algorithm: MANIFEST_ALGORITHM,
      targets: INTEGRITY_TARGETS.map((target, index) => ({
        ...target,
        size: 1000 + index,
        sha256: String(index).repeat(64),
      })),
    };
    expect(generator.serializeManifest(manifest)).toBe(serializeManifest(manifest));
  });

  it('take the exact SDK version from sdk/typescript/package.json', () => {
    expect(generator.readSdkVersion()).toBe(SDK_VERSION);
  });
});

describe('generate', () => {
  it('writes a release manifest with every target that the SDK validator accepts', () => {
    const result = run(['generate', ...releaseArgs()]);
    expect(result.status, result.stderr).toBe(0);
    const manifest = validated(result.stdout, 'release');
    expect(manifest.sdkVersion).toBe(SDK_VERSION);
    expect(manifest.targets.map(({ id, size, sha256: digest }) => ({ id, size, digest }))).toEqual([
      { id: 'linux-x64-gnu', size: readFileSync(linux).length, digest: sha256(linux) },
      { id: 'win32-x64-msvc', size: readFileSync(windows).length, digest: sha256(windows) },
    ]);
  });

  it.each([
    ['linux-x64-gnu', () => linux],
    ['win32-x64-msvc', () => windows],
  ])('writes a local manifest for %s only', (id, file) => {
    const result = run(['generate', '--channel', 'local', '--target', `${id}=${file()}`]);
    expect(result.status, result.stderr).toBe(0);
    const manifest = validated(result.stdout, 'local');
    expect(manifest.targets.map((entry) => entry.id)).toEqual([id]);
  });

  it('is deterministic: same output for repeated runs and any argument order', () => {
    const first = run(['generate', ...releaseArgs()]);
    const again = run(['generate', ...releaseArgs()]);
    const reordered = run([
      'generate',
      '--target',
      `win32-x64-msvc=${windows}`,
      '--target',
      `linux-x64-gnu=${linux}`,
      '--channel',
      'release',
    ]);
    expect(first.status).toBe(0);
    expect(again.stdout).toBe(first.stdout);
    expect(reordered.stdout).toBe(first.stdout);
  });

  it('produces a different manifest when an artifact changes', () => {
    const before = run(['generate', ...releaseArgs()]).stdout;
    const changed = artifact('linux-changed.node', 'synthetic linux addon byteS');
    const sameSizeChange = run(['generate', ...releaseArgs(changed)]).stdout;
    const longer = artifact('linux-longer.node', 'synthetic linux addon bytes!');
    const sizeChange = run(['generate', ...releaseArgs(longer)]).stdout;
    expect(sameSizeChange).not.toBe(before);
    expect(sizeChange).not.toBe(before);
    expect(validated(sameSizeChange, 'release').targets[0]?.sha256).toBe(sha256(changed));
    expect(validated(sizeChange, 'release').targets[0]?.size).toBe(readFileSync(longer).length);
  });

  it('writes no paths, user names, host names or timestamps', () => {
    const text = run(['generate', ...releaseArgs()]).stdout;
    expect(text).not.toContain(workspace);
    expect(text).not.toContain('linux.node');
    expect(text).not.toMatch(/\d{4}-\d{2}-\d{2}/);
    expect(text).not.toMatch(/[\\]/);
    const user = userInfo().username;
    if (user.length >= 3) {
      expect(text).not.toContain(user);
    }
    const host = hostname();
    if (host.length >= 3) {
      expect(text).not.toContain(host);
    }
  });

  it('writes to a new file with --out and never overwrites an existing one', () => {
    const out = join(workspace, 'out', 'native-integrity.json');
    mkdirSync(join(workspace, 'out'), { recursive: true });
    const first = run(['generate', ...releaseArgs(), '--out', out]);
    expect(first.status, first.stderr).toBe(0);
    expect(first.stdout).toBe('');
    const written = readFileSync(out, 'utf8');
    validated(written, 'release');
    writeFileSync(out, 'previous content');
    const second = run(['generate', ...releaseArgs(), '--out', out]);
    expect(second.status).toBe(1);
    expect(second.stderr).toMatch(/refusing to overwrite/);
    expect(readFileSync(out, 'utf8')).toBe('previous content');
  });
});

describe('generate refuses invalid input (exit status 1)', () => {
  it.each([
    [
      'a release manifest without every target',
      () => ['--channel', 'release', '--target', `linux-x64-gnu=${linux}`],
      /release manifest needs every supported target; missing: win32-x64-msvc/,
    ],
    [
      'a duplicated target',
      () => [...releaseArgs(), '--target', `linux-x64-gnu=${linux}`],
      /target linux-x64-gnu is given more than once/,
    ],
    [
      'an unknown target',
      () => ['--channel', 'local', '--target', `linux-arm64-gnu=${linux}`],
      /unknown target linux-arm64-gnu/,
    ],
    [
      'a local manifest with two targets',
      () => [
        '--channel',
        'local',
        '--target',
        `linux-x64-gnu=${linux}`,
        '--target',
        `win32-x64-msvc=${windows}`,
      ],
      /local manifest needs exactly one target; got 2/,
    ],
    [
      'a missing artifact',
      () => ['--channel', 'local', '--target', `linux-x64-gnu=${join(workspace, 'missing.node')}`],
      /cannot read artifact .*missing\.node: ENOENT/,
    ],
    [
      'a directory as artifact',
      () => ['--channel', 'local', '--target', `linux-x64-gnu=${workspace}`],
      /is not a regular file/,
    ],
    [
      'an empty artifact',
      () => ['--channel', 'local', '--target', `linux-x64-gnu=${artifact('empty.node', '')}`],
      /has 0 bytes; allowed is 1 to 67108864/,
    ],
  ])('%s', (_name, args, expected) => {
    const result = run(['generate', ...args()]);
    expect(result.status).toBe(1);
    expect(result.stdout).toBe('');
    expect(result.stderr).toMatch(expected);
  });

  it('an artifact larger than 64 MiB (sparse file, not read)', () => {
    const large = join(workspace, 'large.node');
    writeFileSync(large, '');
    truncateSync(large, MAX_ARTIFACT_BYTES + 1);
    const result = run(['generate', '--channel', 'local', '--target', `linux-x64-gnu=${large}`]);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/has 67108865 bytes; allowed is 1 to 67108864/);
    rmSync(large);
  });

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'an artifact without read permission (skipped on Windows and for root, where chmod cannot deny reading)',
    () => {
      const locked = artifact('locked.node', 'x');
      chmodSync(locked, 0o000);
      try {
        const result = run([
          'generate',
          '--channel',
          'local',
          '--target',
          `linux-x64-gnu=${locked}`,
        ]);
        expect(result.status).toBe(1);
        expect(result.stderr).toMatch(/cannot read artifact .*: EACCES/);
      } finally {
        chmodSync(locked, 0o600);
      }
    },
  );
});

// ---------------------------------------------------------------------------------------------
// File reading: P1-F01 (bounded manifest reads) and P1-F02 (stable artifact reads).

interface Trace {
  opened: number[];
  closed: number[];
  reads: number;
  zeroReads: number;
  bytesRead: number;
  fstats: number;
  stats: number;
}
interface Hooks {
  /** Replaces the path stat used for the final path-identity check. */
  stat?: (path: string) => BigIntStats;
  /** Replaces fstat; `call` counts from 1. */
  fstat?: (descriptor: number, call: number) => BigIntStats;
  afterFstat?: (call: number) => void;
  /** Called after every read; `zeroReads` counts reads that returned 0 (end of file). */
  afterRead?: (trace: Trace, count: number) => void;
  read?: (
    descriptor: number,
    buffer: Buffer,
    offset: number,
    length: number,
    position: number,
  ) => number;
}

/** The script's real file access, traced, with hooks at exact points. */
function traced(hooks: Hooks = {}): { io: FileIo; trace: Trace } {
  const real = generator.nodeFileIo;
  const trace: Trace = {
    opened: [],
    closed: [],
    reads: 0,
    zeroReads: 0,
    bytesRead: 0,
    fstats: 0,
    stats: 0,
  };
  const io: FileIo = {
    open: (path) => {
      const descriptor = real.open(path);
      trace.opened.push(descriptor);
      return descriptor;
    },
    fstat: (descriptor) => {
      trace.fstats += 1;
      const stats = hooks.fstat ? hooks.fstat(descriptor, trace.fstats) : real.fstat(descriptor);
      hooks.afterFstat?.(trace.fstats);
      return stats;
    },
    stat: (path) => {
      trace.stats += 1;
      return hooks.stat ? hooks.stat(path) : real.stat(path);
    },
    read: (descriptor, buffer, offset, length, position) => {
      const count = hooks.read
        ? hooks.read(descriptor, buffer, offset, length, position)
        : real.read(descriptor, buffer, offset, length, position);
      trace.reads += 1;
      trace.bytesRead += count;
      if (count === 0) {
        trace.zeroReads += 1;
      }
      hooks.afterRead?.(trace, count);
      return count;
    },
    close: (descriptor) => {
      trace.closed.push(descriptor);
      real.close(descriptor);
    },
  };
  return { io, trace };
}

/** fstat that always returns the first result: simulates timestamps that do not change. */
function frozenFstat(): (descriptor: number) => BigIntStats {
  let first: BigIntStats | undefined;
  return (descriptor) => {
    first ??= generator.nodeFileIo.fstat(descriptor);
    return first;
  };
}

function file(name: string, size: number): string {
  const path = join(workspace, name);
  writeFileSync(path, Buffer.alloc(size, 0x61));
  // An old modification time, so that a later write changes it even on file systems whose
  // timestamps are coarse (a write in the same clock tick as the creation could keep it).
  utimesSync(path, new Date('2000-01-01T00:00:00Z'), new Date('2000-01-01T00:00:00Z'));
  return path;
}

function overwrite(path: string, position: number, text: string): void {
  const descriptor = openSync(path, 'r+');
  try {
    writeSync(descriptor, Buffer.from(text), 0, text.length, position);
  } finally {
    closeSync(descriptor);
  }
}

/**
 * Whether this platform lets a file be renamed over a file that is open for reading. Linux and
 * macOS do; Windows may refuse (EPERM, EACCES or EBUSY). Any other failure is a real error.
 */
function renameOverOpenFileSupported(): boolean {
  const target = join(workspace, 'probe-target.bin');
  const source = join(workspace, 'probe-source.bin');
  writeFileSync(target, 'target');
  writeFileSync(source, 'source');
  const descriptor = openSync(target, 'r');
  try {
    renameSync(source, target);
    return true;
  } catch (error) {
    const code = (error as { code?: unknown }).code;
    if (
      process.platform === 'win32' &&
      (code === 'EPERM' || code === 'EACCES' || code === 'EBUSY')
    ) {
      return false;
    }
    throw error;
  } finally {
    closeSync(descriptor);
    rmSync(source, { force: true });
  }
}

function expectAllClosed(trace: Trace): void {
  expect(trace.opened.length).toBeGreaterThan(0);
  expect([...trace.closed].sort()).toEqual([...trace.opened].sort());
}

describe('artifact reading through one descriptor (P1-F02)', () => {
  it('reads in several parts and returns the digest of the whole file', () => {
    const path = file('parts.node', 100);
    const { io, trace } = traced();
    const result = generator.measureArtifact(path, { io, chunkSize: 7 });
    expect(result).toEqual({ size: 100, sha256: sha256(path) });
    expect(trace.reads).toBeGreaterThan(20);
    expectAllClosed(trace);
  });

  it('reads each pass up to size + 1 bytes, twice, and no more', () => {
    const path = file('bound.node', 64);
    const { io, trace } = traced();
    generator.measureArtifact(path, { io, chunkSize: 16 });
    expect(trace.bytesRead).toBe(2 * 64);
    expect(trace.zeroReads).toBe(2);
  });

  it('rejects a same-size change made during the first read', () => {
    const path = file('same-size-first.node', 64);
    const { io, trace } = traced({
      afterRead: (state) => {
        if (state.reads === 1) {
          overwrite(path, 40, 'changed');
        }
      },
    });
    expect(() => generator.measureArtifact(path, { io, chunkSize: 8 })).toThrow(
      `artifact ${path} changed while it was read`,
    );
    expectAllClosed(trace);
  });

  it('rejects a same-size change made after both reads (metadata comparison)', () => {
    const path = file('same-size-after.node', 64);
    const { io, trace } = traced({
      afterRead: (state, count) => {
        if (count === 0 && state.zeroReads === 2) {
          overwrite(path, 10, 'changed');
        }
      },
    });
    expect(() => generator.measureArtifact(path, { io, chunkSize: 8 })).toThrow(
      'changed while it was read',
    );
    expectAllClosed(trace);
  });

  it('rejects a same-size change between the reads even when timestamps do not change (second read)', () => {
    const path = file('same-size-between.node', 64);
    const { io, trace } = traced({
      fstat: frozenFstat(),
      afterRead: (state, count) => {
        if (count === 0 && state.zeroReads === 1) {
          overwrite(path, 10, 'changed');
        }
      },
    });
    expect(() => generator.measureArtifact(path, { io, chunkSize: 8 })).toThrow(
      'changed while it was read',
    );
    expectAllClosed(trace);
  });

  it('rejects growth during reading after at most size + 1 bytes (byte count)', () => {
    const path = file('grows.node', 64);
    const { io, trace } = traced({
      fstat: frozenFstat(),
      afterRead: (state) => {
        if (state.reads === 1) {
          appendFileSync(path, Buffer.alloc(1_048_576, 0x62));
        }
      },
    });
    expect(() => generator.measureArtifact(path, { io, chunkSize: 8 })).toThrow(
      'changed while it was read',
    );
    expect(trace.bytesRead).toBeLessThanOrEqual(65);
    expectAllClosed(trace);
  });

  it('rejects truncation during reading (byte count)', () => {
    const path = file('shrinks.node', 64);
    const { io, trace } = traced({
      fstat: frozenFstat(),
      afterRead: (state) => {
        if (state.reads === 1) {
          truncateSync(path, 10);
        }
      },
    });
    expect(() => generator.measureArtifact(path, { io, chunkSize: 8 })).toThrow(
      'changed while it was read',
    );
    expectAllClosed(trace);
  });

  it('rejects a path whose final stat names a different file (injected; every platform)', () => {
    // The descriptor, its metadata and both reads stay consistent; only the final path stat
    // describes another file. This reaches the path-identity comparison on every platform,
    // without renaming over an open file (which Windows may refuse with EPERM).
    const path = file('identity.node', 64);
    const other = file('identity-other.node', 64);
    const real = generator.nodeFileIo;
    const original = real.stat(path);
    const different = real.stat(other);
    expect(different.dev !== original.dev || different.ino !== original.ino).toBe(true);
    const { io, trace } = traced({
      stat: (statPath) => (statPath === path ? real.stat(other) : real.stat(statPath)),
    });
    expect(() => generator.measureArtifact(path, { io, chunkSize: 8 })).toThrow(
      `artifact ${path} was removed or replaced while it was read`,
    );
    // Both reads completed and the metadata comparison passed before the final stat.
    expect(trace.zeroReads).toBe(2);
    expect(trace.bytesRead).toBe(2 * 64);
    expect(trace.fstats).toBe(2);
    expect(trace.stats).toBe(1);
    expectAllClosed(trace);
  });

  it('rejects a path that no longer exists at the final check (injected; every platform)', () => {
    const path = file('identity-gone.node', 64);
    const { io, trace } = traced({
      stat: () => {
        throw Object.assign(new Error('no such file'), { code: 'ENOENT' });
      },
    });
    expect(() => generator.measureArtifact(path, { io, chunkSize: 8 })).toThrow(
      `artifact ${path} was removed or replaced while it was read`,
    );
    expect(trace.zeroReads).toBe(2);
    expect(trace.stats).toBe(1);
    expectAllClosed(trace);
  });

  it('rejects a path replaced on the real file system (where renaming over an open file is supported)', (context) => {
    if (!renameOverOpenFileSupported()) {
      // Some Windows systems refuse to rename over an open file (EPERM). The injected tests
      // above cover the path-identity check there; EPERM is never counted as a pass.
      context.skip();
    }
    const path = file('replaced.node', 64);
    const other = file('replacement.node', 64);
    // Replacing the path also changes the original file's ctime (one link fewer), which the
    // metadata comparison would catch first; frozen metadata isolates the path check.
    const { io, trace } = traced({
      fstat: frozenFstat(),
      afterRead: (state, count) => {
        if (count === 0 && state.zeroReads === 2) {
          renameSync(other, path);
        }
      },
    });
    expect(() => generator.measureArtifact(path, { io, chunkSize: 8 })).toThrow(
      `artifact ${path} was removed or replaced while it was read`,
    );
    expectAllClosed(trace);
  });

  it('reports a read error and closes the descriptor', () => {
    const path = file('read-error.node', 64);
    const { io, trace } = traced({
      read: () => {
        throw Object.assign(new Error('i/o error'), { code: 'EIO' });
      },
    });
    expect(() => generator.measureArtifact(path, { io })).toThrow(
      `cannot read artifact ${path}: EIO`,
    );
    expectAllClosed(trace);
  });

  it('rejects an inconsistent read result', () => {
    const path = file('inconsistent.node', 64);
    const { io, trace } = traced({ read: (_descriptor, _buffer, _offset, length) => length + 1 });
    expect(() => generator.measureArtifact(path, { io })).toThrow(/inconsistent read result/);
    expectAllClosed(trace);
  });

  it('takes the file type from the opened descriptor and closes it', () => {
    const directory = join(workspace, 'a-directory.node');
    mkdirSync(directory, { recursive: true });
    const { io, trace } = traced();
    expect(() => generator.measureArtifact(directory, { io })).toThrow(
      `artifact ${directory} is not a regular file`,
    );
    // On Windows a directory cannot be opened for reading at all; nothing is then left open.
    expect([...trace.closed].sort()).toEqual([...trace.opened].sort());
  });

  it('closes the descriptor when the size is out of bounds', () => {
    const path = join(workspace, 'empty-traced.node');
    writeFileSync(path, '');
    const { io, trace } = traced();
    expect(() => generator.measureArtifact(path, { io })).toThrow(/has 0 bytes/);
    expect(trace.bytesRead).toBe(0);
    expectAllClosed(trace);
  });
});

describe('manifest reading is bounded (P1-F01)', () => {
  it('reads a manifest in one pass through one descriptor', () => {
    const path = file('one-pass.json', 300);
    const { io, trace } = traced();
    const bytes = generator.readManifestFile(path, { io, chunkSize: 64 });
    expect(Buffer.compare(bytes, readFileSync(path))).toBe(0);
    expect(trace.bytesRead).toBe(300);
    expect(trace.zeroReads).toBe(1);
    expectAllClosed(trace);
  });

  it('a manifest that grows after it was measured is rejected after at most size + 1 bytes', () => {
    const path = file('grows.json', 100);
    const { io, trace } = traced({
      afterFstat: (call) => {
        if (call === 1) {
          appendFileSync(path, Buffer.alloc(1_048_576, 0x20));
        }
      },
    });
    expect(() => generator.readManifestFile(path, { io })).toThrow(
      `manifest ${path} changed while it was read`,
    );
    expect(trace.bytesRead).toBeLessThanOrEqual(101);
    expectAllClosed(trace);
  });

  it('a manifest at the limit that grows is rejected after at most MAX_MANIFEST_BYTES + 1 bytes', () => {
    const path = file('limit-grows.json', MAX_MANIFEST_BYTES);
    const { io, trace } = traced({
      afterFstat: (call) => {
        if (call === 1) {
          appendFileSync(path, Buffer.alloc(1_048_576, 0x20));
        }
      },
    });
    expect(() => generator.readManifestFile(path, { io })).toThrow('changed while it was read');
    expect(trace.bytesRead).toBeLessThanOrEqual(MAX_MANIFEST_BYTES + 1);
    expectAllClosed(trace);
  });

  it('a manifest larger than the bound when measured is rejected without reading it', () => {
    const path = file('too-large.json', MAX_MANIFEST_BYTES + 1);
    const { io, trace } = traced();
    expect(() => generator.readManifestFile(path, { io })).toThrow(
      `manifest ${path} is larger than 16384 bytes (16385)`,
    );
    expect(trace.reads).toBe(0);
    expectAllClosed(trace);
  });

  it('a same-size change during reading is rejected', () => {
    const path = file('same-size.json', 300);
    const { io, trace } = traced({
      afterRead: (state) => {
        if (state.reads === 1) {
          overwrite(path, 200, 'changed');
        }
      },
    });
    expect(() => generator.readManifestFile(path, { io, chunkSize: 64 })).toThrow(
      'changed while it was read',
    );
    expectAllClosed(trace);
  });
});

describe.skipIf(process.platform === 'win32')('FIFOs do not block the generator', () => {
  let fifo = '';
  beforeAll(() => {
    fifo = join(workspace, 'pipe');
    const made = spawnSync('mkfifo', [fifo]);
    if (made.status !== 0) {
      throw new Error('mkfifo is not available');
    }
  });

  it('rejects a FIFO given as artifact without waiting for a writer', () => {
    const result = spawnSync(
      process.execPath,
      [SCRIPT, 'generate', '--channel', 'local', '--target', `linux-x64-gnu=${fifo}`],
      { encoding: 'utf8', timeout: 5000 },
    );
    expect(result.signal).toBeNull();
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/is not a regular file/);
  }, 20_000);

  it('rejects a FIFO given as manifest without waiting for a writer', () => {
    const result = spawnSync(
      process.execPath,
      [SCRIPT, 'check', '--manifest', fifo, ...releaseArgs()],
      { encoding: 'utf8', timeout: 5000 },
    );
    expect(result.signal).toBeNull();
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/manifest .* is not a regular file/);
  }, 20_000);
});

describe('command-line usage errors (exit status 2)', () => {
  it.each([
    ['no command', []],
    ['an unknown command', ['update', ...releaseArgs()]],
    ['an unknown channel', ['generate', '--channel', 'development', '--target', 'linux-x64-gnu=a']],
    ['a missing channel', ['generate', '--target', 'linux-x64-gnu=a']],
    ['no target', ['generate', '--channel', 'local']],
    ['a target without a file', ['generate', '--channel', 'local', '--target', 'linux-x64-gnu=']],
    ['a target without an id', ['generate', '--channel', 'local', '--target', '=a.node']],
    [
      'an unknown option',
      ['generate', '--channel', 'local', '--target', 'linux-x64-gnu=a', '--force'],
    ],
    ['an option without its value', ['generate', '--channel']],
    [
      '--manifest for generate',
      ['generate', '--channel', 'local', '--target', 'linux-x64-gnu=a', '--manifest', 'x'],
    ],
    ['check without --manifest', ['check', '--channel', 'local', '--target', 'linux-x64-gnu=a']],
  ])('%s', (_name, args) => {
    const result = run(args);
    expect(result.status).toBe(2);
    expect(result.stderr).toMatch(/usage: native-manifest\.mjs/);
  });
});

describe('check', () => {
  let release = '';
  let local = '';

  beforeAll(() => {
    release = join(workspace, 'release.json');
    writeFileSync(release, run(['generate', ...releaseArgs()]).stdout);
    local = join(workspace, 'local.json');
    writeFileSync(
      local,
      run(['generate', '--channel', 'local', '--target', `linux-x64-gnu=${linux}`]).stdout,
    );
  });

  it('accepts a manifest that matches the artifacts', () => {
    const result = run(['check', '--manifest', release, ...releaseArgs()]);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).toMatch(/^OK: /);
    const localCheck = run([
      'check',
      '--manifest',
      local,
      '--channel',
      'local',
      '--target',
      `linux-x64-gnu=${linux}`,
    ]);
    expect(localCheck.status, localCheck.stderr).toBe(0);
  });

  it('detects an artifact that no longer matches', () => {
    const changed = artifact('linux-check.node', 'synthetic linux addon byteZ');
    const result = run(['check', '--manifest', release, ...releaseArgs(changed)]);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(
      /does not match the given artifacts: line 12: expected .*sha256.*found .*sha256/,
    );
  });

  it('never accepts a local manifest as a release manifest', () => {
    const result = run(['check', '--manifest', local, ...releaseArgs()]);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/does not match/);
  });

  it.each([
    ['CRLF line endings', (text: string) => text.replace(/\n/g, '\r\n')],
    ['a byte-order mark', (text: string) => `\ufeff${text}`],
    ['a changed version', (text: string) => text.replace(`"${SDK_VERSION}"`, '"9.9.9"')],
    [
      'a duplicated key',
      (text: string) =>
        text.replace('"channel": "release",', '"channel": "release",\n  "channel": "release",'),
    ],
    [
      'upper-case digests',
      (text: string) =>
        text.replace(
          /"sha256": "([0-9a-f]{64})"/g,
          (_m, d: string) => `"sha256": "${d.toUpperCase()}"`,
        ),
    ],
  ])('detects a manifest with %s', (_name, change) => {
    const altered = join(workspace, `altered-${_name.replace(/\W+/g, '-')}.json`);
    const original = readFileSync(release, 'utf8');
    const text = change(original);
    expect(text).not.toBe(original);
    writeFileSync(altered, text);
    const result = run(['check', '--manifest', altered, ...releaseArgs()]);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/does not match/);
  });

  it('refuses a manifest file larger than the bound without reading it as a manifest', () => {
    const large = join(workspace, 'large.json');
    writeFileSync(large, ' '.repeat(MAX_MANIFEST_BYTES + 1));
    const result = run(['check', '--manifest', large, ...releaseArgs()]);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/is larger than 16384 bytes \(16385\)/);
  });

  it('refuses a missing manifest file', () => {
    const result = run(['check', '--manifest', join(workspace, 'none.json'), ...releaseArgs()]);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/cannot read manifest .*: ENOENT/);
  });

  it('refuses invalid artifact input in check mode as well', () => {
    const result = run([
      'check',
      '--manifest',
      release,
      '--channel',
      'release',
      '--target',
      `linux-x64-gnu=${linux}`,
    ]);
    expect(result.status).toBe(1);
    expect(result.stderr).toMatch(/missing: win32-x64-msvc/);
  });
});
