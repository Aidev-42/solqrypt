/**
 * Verified native loading (milestone M4.2.1b phase 3; src/native/verified-load.ts), with an
 * injected, in-memory file system and a loader spy.
 *
 * Nothing here loads native code: the loader is a spy that records the path it would load and
 * returns a fake module. Every refusal asserts that the spy was never called, which is the
 * property that matters: no native code runs before every check has passed. File-system behaviour
 * that Windows does not allow with real files (FIFOs, special descriptors, inconsistent reads,
 * replacement while open) is simulated here, so these tests run on every platform. Real files and
 * the genuine addon are covered in verified-load-real.test.ts and the packaging scripts.
 */
import { createHash } from 'node:crypto';
import { posix } from 'node:path';
import { describe, expect, it } from 'vitest';

import {
  INTEGRITY_TARGETS,
  serializeManifest,
  type IntegrityEntry,
  type IntegrityManifest,
} from '../src/native/integrity.js';
import {
  MAX_PACKAGE_JSON_BYTES,
  NativeLoadFailure,
  loadVerifiedNativeModule,
  type EntryKind,
  type FailureReason,
  type FileStats,
  type VerifiedLoadEnvironment,
} from '../src/native/verified-load.js';
import { windowsDirectoryProblem, type DirectoryEntry } from '../src/native/windows-directory.js';

const VERSION = '0.1.0';
const ADDON = Buffer.from('synthetic addon bytes: never loaded, only hashed '.repeat(40));

type Kind = 'file' | 'dir' | 'symlink' | 'fifo';

interface VirtualNode {
  kind: Kind;
  bytes: Buffer;
  target: string;
  ino: bigint;
  mtimeNs: bigint;
}

interface Hooks {
  open?: (path: string) => void;
  read?: (path: string, position: number, wanted: number, real: number) => number;
  fstat?: (path: string, call: number, stats: FileStats) => FileStats;
  stat?: (path: string, stats: FileStats) => FileStats;
  readdir?: (directory: string) => DirectoryEntry[];
  entryKind?: (path: string) => EntryKind | undefined;
}

function errno(code: string): Error {
  return Object.assign(new Error(code), { code });
}

/** A small POSIX-style file system with symbolic links, FIFOs and failure hooks. */
class VirtualFs {
  readonly nodes = new Map<string, VirtualNode>();
  readonly hooks: Hooks = {};
  readonly descriptors = new Map<number, { path: string; node: VirtualNode; fstats: number }>();
  opened = 0;
  closed = 0;
  readCalls = 0;
  /** Per file: the end offset of the furthest read request. */
  bytesRequested: Record<string, number> = {};
  bytesRead: Record<string, number> = {};
  private next = 3;
  private inode = 100n;

  private add(path: string, node: Partial<VirtualNode> & { kind: Kind }): void {
    let directory = posix.dirname(path);
    while (directory !== '/' && !this.nodes.has(directory)) {
      this.nodes.set(directory, this.node({ kind: 'dir' }));
      directory = posix.dirname(directory);
    }
    this.nodes.set(path, this.node(node));
  }

  private node(partial: Partial<VirtualNode> & { kind: Kind }): VirtualNode {
    this.inode += 1n;
    return {
      bytes: Buffer.alloc(0),
      target: '',
      ino: this.inode,
      mtimeNs: 1_000_000n,
      ...partial,
    };
  }

  file(path: string, bytes: Buffer | string): void {
    this.add(path, { kind: 'file', bytes: Buffer.from(bytes) });
  }

  directory(path: string): void {
    this.add(path, { kind: 'dir' });
  }

  symlink(path: string, target: string): void {
    this.add(path, { kind: 'symlink', target });
  }

  fifo(path: string): void {
    this.add(path, { kind: 'fifo' });
  }

  /** Replaces the content in place (same inode), as a writer would. */
  overwrite(path: string, bytes: Buffer): void {
    const node = this.nodes.get(this.realpath(path));
    if (node === undefined) {
      throw new Error(`no ${path}`);
    }
    node.bytes = Buffer.from(bytes);
    node.mtimeNs += 1n;
  }

  realpath(path: string): string {
    let resolved = '/';
    const parts = posix
      .normalize(path)
      .split('/')
      .filter((part) => part !== '');
    for (let steps = 0; parts.length > 0; steps += 1) {
      if (steps > 64) {
        throw errno('ELOOP');
      }
      const part = parts.shift() ?? '';
      const candidate = posix.join(resolved, part);
      const node = this.nodes.get(candidate);
      if (node === undefined) {
        throw errno('ENOENT');
      }
      if (node.kind === 'symlink') {
        parts.unshift(...node.target.split('/').filter((piece) => piece !== ''));
        resolved = node.target.startsWith('/') ? '/' : resolved;
        continue;
      }
      resolved = candidate;
    }
    return resolved;
  }

  stats(node: VirtualNode): FileStats {
    return {
      isFile: () => node.kind === 'file',
      size: BigInt(node.bytes.length),
      dev: 1n,
      ino: node.ino,
      mtimeNs: node.mtimeNs,
      ctimeNs: node.mtimeNs,
    };
  }

  api(): VerifiedLoadEnvironment['fs'] {
    return {
      open: (path) => {
        this.hooks.open?.(path);
        const real = this.realpath(path);
        const node = this.nodes.get(real);
        if (node === undefined) {
          throw errno('ENOENT');
        }
        if (node.kind === 'dir') {
          throw errno('EISDIR');
        }
        const descriptor = this.next;
        this.next += 1;
        this.opened += 1;
        this.descriptors.set(descriptor, { path: real, node, fstats: 0 });
        return descriptor;
      },
      fstat: (descriptor) => {
        const open = this.descriptors.get(descriptor);
        if (open === undefined) {
          throw errno('EBADF');
        }
        open.fstats += 1;
        const stats = this.stats(open.node);
        return this.hooks.fstat?.(open.path, open.fstats, stats) ?? stats;
      },
      read: (descriptor, buffer, offset, length, position) => {
        const open = this.descriptors.get(descriptor);
        if (open === undefined) {
          throw errno('EBADF');
        }
        if (open.node.kind !== 'file') {
          throw new Error('a non-regular file must never be read');
        }
        this.readCalls += 1;
        // The furthest byte any read asked for (reads may overlap only at the end-of-file probe).
        this.bytesRequested[open.path] = Math.max(
          this.bytesRequested[open.path] ?? 0,
          position + length,
        );
        const available = open.node.bytes.subarray(position, position + length);
        buffer.set(available, offset);
        const count =
          this.hooks.read?.(open.path, position, length, available.length) ?? available.length;
        if (Number.isSafeInteger(count) && count > 0) {
          this.bytesRead[open.path] = (this.bytesRead[open.path] ?? 0) + count;
        }
        return count;
      },
      close: (descriptor) => {
        if (!this.descriptors.delete(descriptor)) {
          throw errno('EBADF');
        }
        this.closed += 1;
      },
      stat: (path) => {
        const node = this.nodes.get(this.realpath(path));
        if (node === undefined) {
          throw errno('ENOENT');
        }
        const stats = this.stats(node);
        return this.hooks.stat?.(path, stats) ?? stats;
      },
      realpath: (path) => this.realpath(path),
      readdir: (directory) => {
        if (this.hooks.readdir !== undefined) {
          return this.hooks.readdir(directory);
        }
        const real = this.realpath(directory);
        const entries: DirectoryEntry[] = [];
        for (const [path, node] of this.nodes) {
          if (posix.dirname(path) === real && path !== real) {
            entries.push({
              name: posix.basename(path),
              kind: node.kind === 'dir' ? 'directory' : node.kind === 'fifo' ? 'other' : node.kind,
            });
          }
        }
        return entries;
      },
      exists: (path) => {
        try {
          this.realpath(path);
          return true;
        } catch {
          return false;
        }
      },
      entryKind: (path) => {
        const hooked = this.hooks.entryKind?.(path);
        if (hooked !== undefined) {
          return hooked;
        }
        let parent: string;
        try {
          parent = this.realpath(posix.dirname(path));
        } catch {
          return 'missing';
        }
        const node = this.nodes.get(posix.join(parent, posix.basename(path)));
        if (node === undefined) {
          return 'missing';
        }
        return node.kind === 'dir' ? 'directory' : node.kind === 'fifo' ? 'other' : node.kind;
      },
    };
  }
}

const sha256 = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex');

interface WorldOptions {
  platform?: 'linux' | 'win32';
  channel?: 'local' | 'release';
  installed?: boolean;
  development?: boolean;
  addonSha256?: unknown;
  pinned?: Buffer;
  addon?: Buffer;
  reported?: unknown;
}

interface World {
  vfs: VirtualFs;
  /** The directories the simulated resolver searches, in order. */
  searchPaths: string[];
  /** Calls of the simulated Node.js resolver. */
  resolverCalls: number;
  /** Replaces the simulated Node.js resolver. */
  resolver?: (name: string) => string | undefined;
  env: VerifiedLoadEnvironment;
  loads: string[];
  packageDirectory: string;
  developmentPath: string;
  manifestPath: string;
  targetId: string;
}

function manifestText(
  channel: 'local' | 'release',
  targetId: string,
  pinned: Buffer,
  sdkVersion = VERSION,
): string {
  const entries: IntegrityEntry[] = INTEGRITY_TARGETS.filter(
    (target) => channel === 'release' || target.id === targetId,
  ).map((target) => ({ ...target, size: pinned.length, sha256: sha256(pinned) }));
  const manifest: IntegrityManifest = {
    schema: 'solqrypt-native-integrity/1',
    sdkVersion,
    channel,
    algorithm: 'sha256',
    targets: entries,
  };
  return serializeManifest(manifest);
}

function world({
  platform = 'linux',
  channel = 'local',
  installed = true,
  development = true,
  addonSha256,
  addon = ADDON,
  pinned = addon,
  reported = VERSION,
}: WorldOptions = {}): World {
  const vfs = new VirtualFs();
  const targetId = platform === 'linux' ? 'linux-x64-gnu' : 'win32-x64-msvc';
  const packageName = `@solqrypt/sdk-native-${targetId}`;
  const packageDirectory = `/app/node_modules/${packageName}`;
  const developmentPath = `/sdk/native/solqrypt-node.${platform}-x64.node`;
  vfs.file('/sdk/package.json', JSON.stringify({ name: '@solqrypt/sdk', version: VERSION }));
  vfs.directory('/sdk/dist');
  vfs.file('/sdk/native-integrity.json', manifestText(channel, targetId, pinned));
  if (development) {
    vfs.file(developmentPath, addon);
  } else {
    vfs.directory('/sdk/native');
  }
  if (installed) {
    vfs.file(
      `${packageDirectory}/package.json`,
      JSON.stringify({
        name: packageName,
        version: VERSION,
        os: [platform],
        cpu: ['x64'],
        solqrypt: {
          kind: 'native-addon',
          platform,
          arch: 'x64',
          sdkVersion: VERSION,
          ...(addonSha256 === undefined ? {} : { addonSha256 }),
        },
      }),
    );
    vfs.file(`${packageDirectory}/solqrypt-node.node`, addon);
    vfs.file(`${packageDirectory}/LICENSE`, 'MIT');
    vfs.file(`${packageDirectory}/README.md`, 'readme');
  }
  vfs.directory('/work');
  const loads: string[] = [];
  const env: VerifiedLoadEnvironment = {
    host: { platform, arch: 'x64', libc: platform === 'linux' ? 'glibc' : 'unknown' },
    moduleDirectory: '/sdk/dist',
    fs: vfs.api(),
    path: {
      resolve: (...paths) => posix.resolve('/work', ...paths),
      join: (...paths) => posix.join(...paths),
      dirname: (path) => posix.dirname(path),
    },
    createSha256: () => {
      const hash = createHash('sha256');
      return {
        update: (bytes) => {
          hash.update(bytes);
        },
        digest: () => hash.digest('hex'),
      };
    },
    packageSearchPaths: () => result.searchPaths,
    // Like Node.js's resolver: the first <dir>/<name>/package.json that is a file (links
    // followed), returned by its real path; MODULE_NOT_FOUND is undefined.
    resolvePackageJson: (name) => {
      result.resolverCalls += 1;
      if (result.resolver !== undefined) {
        return result.resolver(name);
      }
      for (const directory of result.searchPaths) {
        try {
          const real = vfs.realpath(`${directory}/${name}/package.json`);
          if (vfs.nodes.get(real)?.kind === 'file') {
            return real;
          }
        } catch {
          // Not there: the next directory.
        }
      }
      return undefined;
    },
    load: (canonicalPath) => {
      loads.push(canonicalPath);
      return { nativeVersion: () => reported };
    },
  };
  const result: World = {
    vfs,
    searchPaths: ['/sdk/dist/node_modules', '/sdk/node_modules', '/app/node_modules'],
    resolverCalls: 0,
    env,
    loads,
    packageDirectory,
    developmentPath,
    manifestPath: '/sdk/native-integrity.json',
    targetId,
  };
  return result;
}

function refusal(w: World, addonPath?: unknown): NativeLoadFailure {
  try {
    loadVerifiedNativeModule(w.env, addonPath);
  } catch (error) {
    expect(error).toBeInstanceOf(NativeLoadFailure);
    // The essential property: no native code was loaded.
    expect(w.loads).toEqual([]);
    // Every descriptor that was opened was closed.
    expect(w.vfs.closed).toBe(w.vfs.opened);
    return error as NativeLoadFailure;
  }
  throw new Error('expected a refusal');
}

function expectRefused(
  w: World,
  reason: FailureReason,
  text: RegExp | string,
  addonPath?: unknown,
): NativeLoadFailure {
  const failure = refusal(w, addonPath);
  expect(failure.reason).toBe(reason);
  if (typeof text === 'string') {
    expect(failure.message).toContain(text);
  } else {
    expect(failure.message).toMatch(text);
  }
  return failure;
}

describe('accepted sources', () => {
  it('1. a valid local development build (no platform package installed)', () => {
    const w = world({ installed: false });
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toEqual([w.developmentPath]);
    expect(w.vfs.closed).toBe(w.vfs.opened);
  });

  it('2. a valid installed platform package (release manifest)', () => {
    const w = world({ channel: 'release' });
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toEqual([`${w.packageDirectory}/solqrypt-node.node`]);
  });

  it('2b. the platform package wins over the development build', () => {
    const w = world({ channel: 'local' });
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toEqual([`${w.packageDirectory}/solqrypt-node.node`]);
  });

  it('3. a valid explicit absolute addonPath, whatever the channel', () => {
    for (const channel of ['local', 'release'] as const) {
      const w = world({ channel });
      w.vfs.file('/bundle/app.node', ADDON);
      loadVerifiedNativeModule(w.env, '/bundle/app.node');
      expect(w.loads).toEqual(['/bundle/app.node']);
    }
  });

  it('4. a relative addonPath is resolved against the working directory', () => {
    const w = world();
    w.vfs.file('/work/lib/app.node', ADDON);
    loadVerifiedNativeModule(w.env, 'lib/app.node');
    expect(w.loads).toEqual(['/work/lib/app.node']);
  });

  it('5a. a pnpm-style symlinked package directory is canonicalized and loaded by its real path', () => {
    const w = world({ installed: false });
    const real =
      '/app/node_modules/.pnpm/sdk-native@0.1.0/node_modules/@solqrypt/sdk-native-linux-x64-gnu';
    w.vfs.file(
      `${real}/package.json`,
      JSON.stringify({
        name: '@solqrypt/sdk-native-linux-x64-gnu',
        version: VERSION,
        os: ['linux'],
        cpu: ['x64'],
        solqrypt: { kind: 'native-addon', platform: 'linux', arch: 'x64', sdkVersion: VERSION },
      }),
    );
    w.vfs.file(`${real}/solqrypt-node.node`, ADDON);
    w.vfs.symlink('/app/node_modules/@solqrypt/sdk-native-linux-x64-gnu', real);
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toEqual([`${real}/solqrypt-node.node`]);
  });

  it('5b. an explicit file symlink is loaded by its canonical target', () => {
    const w = world();
    w.vfs.file('/store/real.node', ADDON);
    w.vfs.symlink('/bundle/link.node', '/store/real.node');
    loadVerifiedNativeModule(w.env, '/bundle/link.node');
    expect(w.loads).toEqual(['/store/real.node']);
  });

  it('5c. an addon inside a platform package that links outside the package is refused', () => {
    const w = world();
    w.vfs.nodes.delete(`${w.packageDirectory}/solqrypt-node.node`);
    w.vfs.file('/elsewhere/solqrypt-node.node', ADDON);
    w.vfs.symlink(`${w.packageDirectory}/solqrypt-node.node`, '/elsewhere/solqrypt-node.node');
    expectRefused(w, 'source', 'outside the package directory');
  });

  it('5d. a development build that links outside native/ is refused', () => {
    const w = world({ installed: false });
    w.vfs.nodes.delete(w.developmentPath);
    w.vfs.file('/elsewhere/build.node', ADDON);
    w.vfs.symlink(w.developmentPath, '/elsewhere/build.node');
    expectRefused(w, 'source', 'outside /sdk/native');
  });
});

describe('the SDK manifest is the only trust anchor', () => {
  it('6a. a missing manifest', () => {
    const w = world();
    w.vfs.nodes.delete(w.manifestPath);
    expectRefused(w, 'manifest', 'manifest of this SDK is missing');
  });

  it.each<[string, (text: string) => Buffer | string, RegExp]>([
    ['a byte-order mark', (text) => `\uFEFF${text}`, /byte-order mark/],
    ['non-canonical whitespace', (text) => text.replace('{\n', '{ \n'), /canonical/],
    ['CRLF line endings', (text) => text.replaceAll('\n', '\r\n'), /canonical/],
    [
      'a duplicate key',
      (text) => text.replace('"channel": "local",', '"channel": "release",\n  "channel": "local",'),
      /canonical/,
    ],
    [
      'an unknown field',
      (text) => text.replace('"algorithm": "sha256",', '"algorithm": "sha256",\n  "extra": 1,'),
      /keys|field/,
    ],
    [
      'invalid UTF-8',
      (text) => Buffer.concat([Buffer.from(text.slice(0, 10)), Buffer.from([0xc3, 0x28])]),
      /UTF-8/,
    ],
    ['invalid JSON', (text) => text.slice(0, -5), /JSON/],
    ['an unknown channel', (text) => text.replace('"local"', '"beta"'), /channel/],
    [
      'another SDK version',
      (text) => text.replace(`"sdkVersion": "${VERSION}"`, '"sdkVersion": "9.9.9"'),
      /SDK version 9\.9\.9/,
    ],
    [
      'an incomplete release manifest',
      (text) => text.replace('"local"', '"release"'),
      /release manifest|target/,
    ],
  ])('6b. a manifest with %s is refused', (_name, mutate, error) => {
    const w = world();
    w.vfs.file(w.manifestPath, mutate(manifestText('local', w.targetId, ADDON)));
    expectRefused(w, 'manifest', error);
  });

  it('6c. a manifest above 16,384 bytes is refused before any byte is read', () => {
    const w = world();
    w.vfs.file(w.manifestPath, Buffer.alloc(16_385, 0x20));
    expectRefused(w, 'manifest', /larger than 16384 bytes/);
    expect(w.vfs.bytesRequested[w.manifestPath] ?? 0).toBe(0);
  });

  it('6d. a manifest that is a FIFO or a directory is refused without reading it', () => {
    for (const make of [
      (v: VirtualFs) => {
        v.fifo('/sdk/native-integrity.json');
      },
      (v: VirtualFs) => {
        v.directory('/sdk/native-integrity.json');
      },
    ]) {
      const w = world();
      w.vfs.nodes.delete(w.manifestPath);
      make(w.vfs);
      expectRefused(w, 'manifest', /not a regular file/);
      expect(w.vfs.bytesRequested[w.manifestPath] ?? 0).toBe(0);
    }
  });

  it('6e. the manifest is read with at most its size + 1 bytes requested', () => {
    const w = world({ installed: false });
    loadVerifiedNativeModule(w.env, undefined);
    const size = Buffer.byteLength(manifestText('local', w.targetId, ADDON));
    expect(w.vfs.bytesRead[w.manifestPath]).toBe(size);
    expect(w.vfs.bytesRequested[w.manifestPath]).toBeLessThanOrEqual(size + 1);
  });

  it('7a. the SDK version comes from the SDK package.json; a manifest for another version is refused', () => {
    const w = world();
    w.vfs.file('/sdk/package.json', JSON.stringify({ name: '@solqrypt/sdk', version: '0.2.0' }));
    expectRefused(w, 'manifest', /for SDK version 0\.1\.0, but this SDK is version 0\.2\.0/);
  });

  it('7b. an SDK package.json that is a FIFO stops the search (fail closed)', () => {
    const w = world();
    w.vfs.nodes.delete('/sdk/package.json');
    w.vfs.fifo('/sdk/package.json');
    expectRefused(w, 'sdk', /not a regular file/);
  });

  it("7b'. a package.json of another package where the SDK's should be is never taken for the SDK", () => {
    const w = world({ installed: false });
    // Same version, other name: only the name tells it apart.
    w.vfs.file('/sdk/package.json', JSON.stringify({ name: 'not-the-sdk', version: VERSION }));
    expectRefused(w, 'sdk', 'the version of this SDK could not be determined');
  });

  it("7b''. the manifest next to the SDK's own package.json is used, never one elsewhere", () => {
    const w = world({ installed: false });
    w.vfs.file('/sdk/dist/native-integrity.json', 'not a manifest');
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toEqual([w.developmentPath]);
  });

  it('7d. the entry of the host target is used, never the entry of another target', () => {
    const linuxBinary = Buffer.from('linux binary '.repeat(50));
    const windowsBinary = Buffer.from('windows binary '.repeat(50));
    const w = world({ platform: 'win32', addon: linuxBinary });
    const manifest: IntegrityManifest = {
      schema: 'solqrypt-native-integrity/1',
      sdkVersion: VERSION,
      channel: 'release',
      algorithm: 'sha256',
      targets: INTEGRITY_TARGETS.map((target) => {
        const pinned = target.id === 'linux-x64-gnu' ? linuxBinary : windowsBinary;
        return { ...target, size: pinned.length, sha256: sha256(pinned) };
      }),
    };
    w.vfs.file(w.manifestPath, serializeManifest(manifest));
    // The Linux binary, pinned for linux-x64-gnu, is not authorized on a Windows host.
    expectRefused(w, 'size', 'are expected');
    w.vfs.overwrite(`${w.packageDirectory}/solqrypt-node.node`, windowsBinary);
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toHaveLength(1);
  });

  it('7c. a local manifest without an entry for this host is refused', () => {
    const w = world();
    w.vfs.file(w.manifestPath, manifestText('local', 'win32-x64-msvc', ADDON));
    expectRefused(
      w,
      'host-entry',
      'local native integrity manifest has no entry for linux-x64-gnu',
    );
  });

  it('never writes the manifest: its bytes are unchanged after loads and refusals', () => {
    const w = world();
    const before = Buffer.from(w.vfs.nodes.get(w.manifestPath)?.bytes ?? Buffer.alloc(0));
    loadVerifiedNativeModule(w.env, undefined);
    w.vfs.overwrite(`${w.packageDirectory}/solqrypt-node.node`, Buffer.from('other'));
    w.loads.length = 0;
    refusal(w);
    expect(w.vfs.nodes.get(w.manifestPath)?.bytes).toEqual(before);
  });
});

describe('host binding', () => {
  it.each<[string, Partial<VerifiedLoadEnvironment['host']>, RegExp]>([
    ['macOS', { platform: 'darwin', arch: 'arm64' }, /no native package exists for darwin-arm64/],
    ['Linux arm64', { platform: 'linux', arch: 'arm64', libc: 'glibc' }, /linux-arm64/],
    ['Linux musl', { libc: 'musl' }, /musl/],
    ['Linux with an unknown C library', { libc: 'unknown' }, /could not be determined/],
  ])('8. %s is refused, also with an explicit addonPath', (_name, host, error) => {
    for (const addonPath of [undefined, '/bundle/app.node']) {
      const w = world();
      w.vfs.file('/bundle/app.node', ADDON);
      Object.assign(w.env, { host: { ...w.env.host, ...host } });
      expectRefused(w, 'unsupported-host', error, addonPath);
    }
  });
});

describe('file verification', () => {
  it('9. a modified addon of identical size is refused (digest)', () => {
    const w = world();
    const changed = Buffer.from(ADDON);
    changed[changed.length - 1] = (changed[changed.length - 1] ?? 0) ^ 1;
    w.vfs.overwrite(`${w.packageDirectory}/solqrypt-node.node`, changed);
    const failure = expectRefused(
      w,
      'digest',
      'does not match the local manifest, target linux-x64-gnu',
    );
    expect(failure.message).toContain(`expected ${sha256(ADDON)}`);
    expect(failure.message).toContain(sha256(changed));
  });

  it('10. truncated and oversized addons are refused before any byte is read', () => {
    for (const bytes of [ADDON.subarray(0, 100), Buffer.concat([ADDON, Buffer.from('x')])]) {
      const w = world();
      w.vfs.overwrite(`${w.packageDirectory}/solqrypt-node.node`, bytes);
      expectRefused(
        w,
        'size',
        `has ${String(bytes.length)} bytes, but ${String(ADDON.length)} are expected`,
      );
      expect(w.vfs.bytesRequested[`${w.packageDirectory}/solqrypt-node.node`] ?? 0).toBe(0);
    }
  });

  it('11. the binary of another target, and a valid but unpinned binary, are refused', () => {
    const other = Buffer.from(ADDON.toString().toUpperCase());
    const w = world({ addon: other, pinned: ADDON });
    expectRefused(w, 'digest', 'does not match');
    const w2 = world();
    w2.vfs.file('/bundle/unpinned.node', Buffer.from('a different, unpinned native binary'));
    expectRefused(w2, 'size', 'are expected', '/bundle/unpinned.node');
  });

  it('19. the addon is read with at most its pinned size + 1 bytes requested', () => {
    const w = world();
    loadVerifiedNativeModule(w.env, undefined);
    const path = `${w.packageDirectory}/solqrypt-node.node`;
    expect(w.vfs.bytesRead[path]).toBe(ADDON.length);
    expect(w.vfs.bytesRequested[path]).toBeLessThanOrEqual(ADDON.length + 1);
  });

  it('18. special files and file-system errors are refused (Windows cannot create these)', () => {
    const path = '/bundle/app.node';
    const cases: [string, (w: World) => void, FailureReason, RegExp][] = [
      [
        'a FIFO',
        (w) => {
          w.vfs.fifo(path);
        },
        'not-regular',
        /not a regular file/,
      ],
      [
        'a directory',
        (w) => {
          w.vfs.directory(path);
        },
        'not-regular',
        /not a regular file/,
      ],
      [
        'a descriptor that reports a non-regular file',
        (w) => {
          w.vfs.file(path, ADDON);
          w.vfs.hooks.fstat = (p, _call, stats) =>
            p === path ? { ...stats, isFile: () => false } : stats;
        },
        'not-regular',
        /not a regular file/,
      ],
      [
        'an open error',
        (w) => {
          w.vfs.file(path, ADDON);
          w.vfs.hooks.open = (p) => {
            if (p === path) {
              throw errno('EACCES');
            }
          };
        },
        'read',
        /could not be opened \(EACCES\)/,
      ],
      [
        'a read error',
        (w) => {
          w.vfs.file(path, ADDON);
          w.vfs.hooks.read = (p, _pos, _wanted, real) => {
            if (p === path) {
              throw errno('EIO');
            }
            return real;
          };
        },
        'read',
        /could not be read \(EIO\)/,
      ],
      [
        'an fstat error after reading',
        (w) => {
          w.vfs.file(path, ADDON);
          w.vfs.hooks.fstat = (p, call, stats) => {
            if (p === path && call === 2) {
              throw errno('EIO');
            }
            return stats;
          };
        },
        'read',
        /could not be inspected \(EIO\)/,
      ],
    ];
    for (const [name, setup, reason, text] of cases) {
      const w = world();
      setup(w);
      expectRefused(w, reason, text, path);
      if (reason === 'not-regular' || name === 'an open error') {
        expect(w.vfs.bytesRead[path] ?? 0).toBe(0);
      }
    }
  });

  it('20. short reads are accepted; invalid counts, early end and extra bytes are refused', () => {
    const path = '/bundle/app.node';
    const ok = world();
    ok.vfs.file(path, ADDON);
    ok.vfs.hooks.read = (_p, _pos, _wanted, real) => Math.min(real, 7);
    loadVerifiedNativeModule(ok.env, path);
    expect(ok.loads).toEqual([path]);

    const cases: [
      string,
      (p: string, pos: number, wanted: number, real: number) => number,
      FailureReason,
      RegExp,
    ][] = [
      ['a negative count', () => -1, 'read', /inconsistent read result -1/],
      [
        'a count above the request',
        (_p, _pos, wanted) => wanted + 1,
        'read',
        /inconsistent read result/,
      ],
      ['a fractional count', () => 0.5, 'read', /inconsistent read result 0\.5/],
      [
        'an early end of file',
        (_p, pos, _w, real) => (pos >= 100 ? 0 : Math.min(real, 100 - pos)),
        'changed',
        /ended after 100 of/,
      ],
      [
        'an extra byte (the file grew)',
        (_p, pos, wanted, real) => (pos + real >= ADDON.length ? Math.min(wanted, real + 1) : real),
        'changed',
        /grew while it was read/,
      ],
    ];
    for (const [, read, reason, text] of cases) {
      const w = world();
      w.vfs.file(path, ADDON);
      w.vfs.hooks.read = (p, pos, wanted, real) => (p === path ? read(p, pos, wanted, real) : real);
      expectRefused(w, reason, text, path);
    }
  });

  it('21. a same-size change, a metadata change and a path replacement during the read are refused', () => {
    const path = '/bundle/app.node';
    const metadata = world();
    metadata.vfs.file(path, ADDON);
    metadata.vfs.hooks.fstat = (p, call, stats) =>
      p === path && call === 2 ? { ...stats, mtimeNs: stats.mtimeNs + 1n } : stats;
    expectRefused(metadata, 'changed', 'changed while it was read', path);

    const sameSize = world();
    sameSize.vfs.file(path, ADDON);
    sameSize.vfs.hooks.read = (p, pos, _w, real) => {
      if (p === path && pos === 0) {
        // A writer changes the content (same size) during the read: the change time moves.
        const node = sameSize.vfs.nodes.get(path);
        if (node !== undefined) {
          node.mtimeNs += 1n;
        }
      }
      return real;
    };
    expectRefused(sameSize, 'changed', 'changed while it was read', path);

    const replaced = world();
    replaced.vfs.file(path, ADDON);
    replaced.vfs.hooks.stat = (p, stats) =>
      p === path ? { ...stats, ino: stats.ino + 999n } : stats;
    expectRefused(replaced, 'changed', 'removed or replaced while it was read', path);
  });

  it('22. every descriptor is closed on success and on every refusal above', () => {
    const w = world();
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.vfs.opened).toBeGreaterThanOrEqual(4);
    expect(w.vfs.closed).toBe(w.vfs.opened);
    expect(w.vfs.descriptors.size).toBe(0);
  });
});

describe('platform package metadata (D6) and source rules', () => {
  it('12a. a matching addonSha256 is accepted', () => {
    const w = world({ addonSha256: sha256(ADDON) });
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toHaveLength(1);
  });

  it.each<[string, unknown]>([
    ['another digest', sha256(Buffer.from('other'))],
    ['upper-case hexadecimal', sha256(ADDON).toUpperCase()],
    ['a number', 42],
    ['an empty string', ''],
  ])('12b. an inconsistent addonSha256 (%s) is refused', (_name, value) => {
    const w = world({ addonSha256: value });
    expectRefused(
      w,
      'metadata',
      'its addonSha256 does not equal the local manifest, target linux-x64-gnu',
    );
  });

  it('12c. a matching addonSha256 never authorizes a file the manifest does not pin', () => {
    const tampered = Buffer.from(ADDON);
    tampered[0] = (tampered[0] ?? 0) ^ 1;
    const w = world({ addon: tampered, pinned: ADDON, addonSha256: sha256(tampered) });
    expectRefused(w, 'digest', 'does not match');
  });

  it('13. no platform package + local manifest: the verified development build', () => {
    const w = world({ installed: false, channel: 'local' });
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toEqual([w.developmentPath]);
  });

  it('14. no platform package + release manifest: never the development build', () => {
    const w = world({ installed: false, channel: 'release' });
    expectRefused(w, 'source', 'is not used with a release manifest');
  });

  it('14b. no platform package and no development build: the package is named', () => {
    const w = world({ installed: false, development: false });
    expectRefused(
      w,
      'source',
      'the native package @solqrypt/sdk-native-linux-x64-gnu is not installed',
    );
  });

  it('15. an invalid platform package never falls back to the development build', () => {
    const w = world();
    w.vfs.file(`${w.packageDirectory}/package.json`, JSON.stringify({ name: 'something else' }));
    expectRefused(w, 'metadata', 'is installed but unusable');
    const w2 = world();
    w2.vfs.overwrite(`${w2.packageDirectory}/solqrypt-node.node`, Buffer.from('tampered'));
    expectRefused(w2, 'size', 'are expected');
    const w3 = world();
    w3.vfs.nodes.delete(`${w3.packageDirectory}/package.json`);
    w3.vfs.fifo(`${w3.packageDirectory}/package.json`);
    // Refused before Node.js's resolver, whose own read of package.json would block on a FIFO.
    expectRefused(w3, 'metadata', 'package.json is not a regular file');
    expect(w3.resolverCalls).toBe(0);
  });

  it('16b. an explicit addonPath modified at the same size is refused by its digest', () => {
    const w = world();
    const changed = Buffer.from(ADDON);
    changed[5] = (changed[5] ?? 0) ^ 1;
    w.vfs.file('/bundle/app.node', changed);
    expectRefused(w, 'digest', 'does not match', '/bundle/app.node');
  });

  it('16. an invalid explicit addonPath never falls back to another source', () => {
    const w = world();
    expectRefused(
      w,
      'not-found',
      'the native addon was not found at /work/missing.node',
      'missing.node',
    );
    const w2 = world();
    w2.vfs.file('/bundle/bad.node', Buffer.from('bad'));
    expectRefused(w2, 'size', 'are expected', '/bundle/bad.node');
  });

  it('keeps the empty and invalid addonPath errors', () => {
    for (const value of ['', 42, null, {}]) {
      expectRefused(world(), 'option', 'addonPath must be a non-empty string', value);
    }
  });
});

describe('Windows directory checks (D5), simulated on every platform', () => {
  it('23. a DLL next to the addon is refused for all three sources', () => {
    const sources: [string, (w: World) => string | undefined, string][] = [
      [
        'platform package',
        (w) => (w.vfs.file(`${w.packageDirectory}/VCRUNTIME140.dll`, 'x'), undefined),
        'VCRUNTIME140.dll',
      ],
      [
        'development build',
        (w) => (w.vfs.file('/sdk/native/bcrypt.DLL', 'x'), undefined),
        'bcrypt.DLL',
      ],
      [
        'explicit addonPath',
        (w) => (
          w.vfs.file('/bundle/app.node', ADDON),
          w.vfs.file('/bundle/foo.dll', 'x'),
          '/bundle/app.node'
        ),
        'foo.dll',
      ],
    ];
    for (const [name, setup, entry] of sources) {
      const w = world({ platform: 'win32', installed: name === 'platform package' });
      const addonPath = setup(w);
      expectRefused(w, 'directory', `it contains ${entry}`, addonPath);
    }
  });

  it('24. unexpected files and subdirectories in a platform package or the development directory are refused', () => {
    const cases: [string, (w: World) => void, string][] = [
      [
        'an extra file',
        (w) => {
          w.vfs.file(`${w.packageDirectory}/extra.txt`, 'x');
        },
        'unexpected entry extra.txt',
      ],
      [
        'a subdirectory',
        (w) => {
          w.vfs.directory(`${w.packageDirectory}/lib`);
        },
        'unexpected entry lib',
      ],
      [
        'a symlinked LICENSE',
        (w) => {
          w.vfs.nodes.delete(`${w.packageDirectory}/LICENSE`);
          w.vfs.file('/x/LICENSE', 'MIT');
          w.vfs.symlink(`${w.packageDirectory}/LICENSE`, '/x/LICENSE');
        },
        'symbolic link or junction',
      ],
    ];
    for (const [, setup, text] of cases) {
      const w = world({ platform: 'win32' });
      setup(w);
      expectRefused(w, 'directory', text);
    }
    const dev = world({ platform: 'win32', installed: false });
    dev.vfs.file('/sdk/native/notes.txt', 'x');
    expectRefused(dev, 'directory', 'unexpected entry notes.txt');
  });

  it('25. unrelated non-DLL files next to an explicit addonPath are allowed', () => {
    const w = world({ platform: 'win32' });
    w.vfs.file('/bundle/app.node', ADDON);
    w.vfs.file('/bundle/app.exe', 'x');
    w.vfs.file('/bundle/data.json', '{}');
    w.vfs.directory('/bundle/resources');
    loadVerifiedNativeModule(w.env, '/bundle/app.node');
    expect(w.loads).toEqual(['/bundle/app.node']);
  });

  it('checks the canonical directory: a DLL next to the real file of a link is found', () => {
    const w = world({ platform: 'win32' });
    w.vfs.file('/store/app.node', ADDON);
    w.vfs.file('/store/ntdll.dll', 'x');
    w.vfs.symlink('/bundle/app.node', '/store/app.node');
    expectRefused(w, 'directory', 'it contains ntdll.dll', '/bundle/app.node');
  });

  it('fails closed when the directory cannot be inspected', () => {
    const w = world({ platform: 'win32' });
    w.vfs.hooks.readdir = () => {
      throw errno('EACCES');
    };
    expectRefused(w, 'directory', /could not be inspected \(EACCES\)/);
  });

  it('a clean Windows platform package and development directory load', () => {
    const w = world({ platform: 'win32' });
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toEqual([`${w.packageDirectory}/solqrypt-node.node`]);
    const dev = world({ platform: 'win32', installed: false });
    loadVerifiedNativeModule(dev.env, undefined);
    expect(dev.loads).toEqual([dev.developmentPath]);
  });

  it('does not apply the Windows rules on Linux', () => {
    const w = world();
    w.vfs.file('/bundle/app.node', ADDON);
    w.vfs.file('/bundle/foo.dll', 'x');
    loadVerifiedNativeModule(w.env, '/bundle/app.node');
    expect(w.loads).toEqual(['/bundle/app.node']);
  });
});

describe('P3-F01: only a genuinely absent platform package allows the development fallback', () => {
  function withoutPackage(options: WorldOptions = {}): World {
    const w = world({ ...options, installed: false });
    expect(w.vfs.api().exists(w.developmentPath)).toBe(true);
    return w;
  }

  it('a package directory with the addon but no package.json is refused, not skipped', () => {
    const w = withoutPackage();
    w.vfs.file(`${w.packageDirectory}/solqrypt-node.node`, ADDON);
    expectRefused(w, 'metadata', `${w.packageDirectory} exists but has no package.json`);
    expect(w.resolverCalls).toBe(0);
  });

  it('an empty package directory is refused', () => {
    const w = withoutPackage();
    w.vfs.directory(w.packageDirectory);
    expectRefused(w, 'metadata', 'exists but has no package.json');
  });

  it('a broken link at the package location (an interrupted pnpm install) is refused', () => {
    const w = withoutPackage();
    w.vfs.symlink(w.packageDirectory, '/app/node_modules/.pnpm/gone/node_modules/x');
    expectRefused(w, 'metadata', 'is a broken link or cannot be resolved (ENOENT)');
  });

  it('a file or another non-directory at the package location is refused', () => {
    const w = withoutPackage();
    w.vfs.file(w.packageDirectory, 'not a package');
    expectRefused(w, 'metadata', `${w.packageDirectory} is not a directory`);
    const w2 = withoutPackage();
    w2.vfs.fifo(w2.packageDirectory);
    expectRefused(w2, 'metadata', 'is not a directory');
  });

  it('a package.json that is a directory or a FIFO is refused before the resolver reads it', () => {
    for (const setup of [
      (w: World) => {
        w.vfs.directory(`${w.packageDirectory}/package.json`);
      },
      (w: World) => {
        w.vfs.fifo(`${w.packageDirectory}/package.json`);
      },
    ]) {
      const w = withoutPackage();
      w.vfs.file(`${w.packageDirectory}/solqrypt-node.node`, ADDON);
      setup(w);
      expectRefused(w, 'metadata', 'package.json is not a regular file');
      expect(w.resolverCalls).toBe(0);
    }
  });

  it('a package location that cannot be inspected is refused', () => {
    const w = withoutPackage();
    w.vfs.hooks.entryKind = (path) => {
      if (path.endsWith('@solqrypt/sdk-native-linux-x64-gnu')) {
        throw errno('EACCES');
      }
      return undefined;
    };
    expectRefused(w, 'metadata', 'could not be inspected (EACCES)');
  });

  it('a package that Node.js resolves elsewhere, or not at all, is refused', () => {
    const w = world();
    w.vfs.file('/elsewhere/package.json', '{}');
    w.resolver = () => '/elsewhere/package.json';
    expectRefused(w, 'metadata', 'Node.js resolves it to /elsewhere/package.json, not to');
    const w2 = world();
    w2.resolver = () => undefined;
    expectRefused(w2, 'metadata', 'Node.js does not resolve it, although');
    const w3 = withoutPackage();
    w3.vfs.file('/global/package.json', '{}');
    w3.resolver = () => '/global/package.json';
    expectRefused(w3, 'metadata', 'outside the locations that were inspected');
  });

  it('a resolver error (for example an exports map without ./package.json) is refused', () => {
    const w = world();
    w.resolver = () => {
      throw Object.assign(
        new Error(
          'Package subpath ./package.json is not defined by "exports"\nRequire stack:\n- x',
        ),
        { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' },
      );
    };
    const failure = expectRefused(
      w,
      'metadata',
      'the package could not be resolved: Package subpath ./package.json is not defined by "exports"',
    );
    expect(failure.message).not.toContain('Require stack');
  });

  it('an incomplete package is refused with a release manifest as well, with the same reason', () => {
    const w = withoutPackage({ channel: 'release' });
    w.vfs.file(`${w.packageDirectory}/solqrypt-node.node`, ADDON);
    expectRefused(w, 'metadata', 'exists but has no package.json');
  });

  it('control: a genuinely absent package still selects the verified development build', () => {
    const w = withoutPackage();
    // A sibling package in the same scope does not make the platform package present.
    w.vfs.directory('/app/node_modules/@solqrypt/sdk');
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toEqual([w.developmentPath]);
    expect(w.resolverCalls).toBe(1);
  });

  it('control: a package found in a later search directory (nested npm layout) loads', () => {
    const w = world();
    w.searchPaths = ['/app/node_modules/x/node_modules', '/app/node_modules'];
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toEqual([`${w.packageDirectory}/solqrypt-node.node`]);
  });

  it('control: the first present location decides; a later valid copy is not used', () => {
    const w = world();
    w.vfs.directory('/sdk/node_modules/@solqrypt/sdk-native-linux-x64-gnu');
    expectRefused(
      w,
      'metadata',
      '/sdk/node_modules/@solqrypt/sdk-native-linux-x64-gnu exists but has no package.json',
    );
  });

  it('control: a pnpm-style link to a complete package loads through its real path', () => {
    const w = withoutPackage();
    const real = '/app/node_modules/.pnpm/p@0.1.0/node_modules/@solqrypt/sdk-native-linux-x64-gnu';
    w.vfs.file(
      `${real}/package.json`,
      JSON.stringify({
        name: '@solqrypt/sdk-native-linux-x64-gnu',
        version: VERSION,
        os: ['linux'],
        cpu: ['x64'],
        solqrypt: { kind: 'native-addon', platform: 'linux', arch: 'x64', sdkVersion: VERSION },
      }),
    );
    w.vfs.file(`${real}/solqrypt-node.node`, ADDON);
    w.vfs.symlink(w.packageDirectory, real);
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toEqual([`${real}/solqrypt-node.node`]);
  });
});

describe('P3-F03: an oversized platform package.json is refused before Node.js resolves it', () => {
  /** The world's own platform package.json, padded with trailing spaces (still valid JSON). */
  function padPackageJson(w: World, size: number): string {
    const path = `${w.packageDirectory}/package.json`;
    const text = w.vfs.nodes.get(path)?.bytes.toString('utf8') ?? '';
    expect(text.length).toBeLessThanOrEqual(size);
    w.vfs.file(path, text + ' '.repeat(size - text.length));
    return path;
  }

  it('a package.json of exactly MAX_PACKAGE_JSON_BYTES (65,536) is resolved and the addon loads', () => {
    expect(MAX_PACKAGE_JSON_BYTES).toBe(65_536);
    const w = world();
    padPackageJson(w, 65_536);
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.resolverCalls).toBe(1);
    expect(w.loads).toEqual([`${w.packageDirectory}/solqrypt-node.node`]);
  });

  it.each([
    ['one byte over the bound (65,537)', 65_537],
    ['far over the bound (16 MiB)', 16 * 1024 * 1024],
  ])(
    'a package.json %s is refused without the resolver, the loader or a development fallback',
    (_name, size) => {
      const w = world();
      // A valid development build is present: a fallback to it would be a loader call.
      expect(w.vfs.api().exists(w.developmentPath)).toBe(true);
      const path = padPackageJson(w, size);
      expectRefused(
        w,
        'metadata',
        `the native package @solqrypt/sdk-native-linux-x64-gnu is installed but unusable: the package could not be resolved: ${path} has ${String(size)} bytes, more than the 65536 allowed`,
      );
      expect(w.resolverCalls).toBe(0);
      expect(w.loads).toEqual([]);
      // Refused from its metadata alone: the file was never read.
      expect(w.vfs.bytesRequested[path]).toBeUndefined();
    },
  );

  it('the bound applies to the release channel as well', () => {
    const w = world({ channel: 'release' });
    padPackageJson(w, 65_537);
    expectRefused(w, 'metadata', 'more than the 65536 allowed');
    expect(w.resolverCalls).toBe(0);
  });
});

describe('P3-F02: a Windows platform package contains exactly its four regular files', () => {
  const file = (name: string): DirectoryEntry => ({ name, kind: 'file' });
  const COMPLETE = ['package.json', 'solqrypt-node.node', 'LICENSE', 'README.md'];

  it.each(COMPLETE)('a directory without %s is refused by the policy', (missing) => {
    const entries = COMPLETE.filter((name) => name !== missing).map(file);
    expect(windowsDirectoryProblem(entries, 'platform-package')).toContain(`it lacks ${missing}`);
  });

  it('a directory with only package.json and the addon is refused (the reported case)', () => {
    expect(
      windowsDirectoryProblem(
        [file('package.json'), file('solqrypt-node.node')],
        'platform-package',
      ),
    ).toBe(
      'it lacks LICENSE, README.md; a platform package contains exactly LICENSE, README.md, package.json, solqrypt-node.node',
    );
  });

  it('the complete set is accepted in any listing order', () => {
    expect(windowsDirectoryProblem(COMPLETE.map(file), 'platform-package')).toBeUndefined();
    expect(
      windowsDirectoryProblem([...COMPLETE].reverse().map(file), 'platform-package'),
    ).toBeUndefined();
  });

  it('names are exact: a differently cased LICENSE is an unexpected entry', () => {
    const entries = ['package.json', 'solqrypt-node.node', 'license', 'README.md'].map(file);
    expect(windowsDirectoryProblem(entries, 'platform-package')).toContain(
      'unexpected entry license',
    );
  });

  it('the development and explicit policies do not require these files', () => {
    expect(
      windowsDirectoryProblem([file('solqrypt-node.win32-x64.node')], 'development'),
    ).toBeUndefined();
    expect(windowsDirectoryProblem([file('app.node')], 'explicit')).toBeUndefined();
  });

  it.each(['LICENSE', 'README.md'])(
    'an installed Windows platform package without %s is refused before loading',
    (missing) => {
      const w = world({ platform: 'win32' });
      w.vfs.nodes.delete(`${w.packageDirectory}/${missing}`);
      expectRefused(w, 'directory', `it lacks ${missing}`);
    },
  );

  it('control: the complete installed Windows platform package loads', () => {
    const w = world({ platform: 'win32' });
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toEqual([`${w.packageDirectory}/solqrypt-node.node`]);
  });
});

describe('every call verifies, and the loaded version is checked', () => {
  it('27. a later call rejects changed bytes before the loader is invoked again', () => {
    const w = world();
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toHaveLength(1);
    const changed = Buffer.from(ADDON);
    changed[10] = (changed[10] ?? 0) ^ 1;
    w.vfs.overwrite(`${w.packageDirectory}/solqrypt-node.node`, changed);
    expect(() => loadVerifiedNativeModule(w.env, undefined)).toThrow(/does not match/);
    expect(w.loads).toHaveLength(1);
    w.vfs.overwrite(`${w.packageDirectory}/solqrypt-node.node`, ADDON);
    loadVerifiedNativeModule(w.env, undefined);
    expect(w.loads).toHaveLength(2);
  });

  it('32. the version reported after loading must equal the SDK version', () => {
    for (const [reported, text] of [
      ['9.9.9', 'the native addon is version 9.9.9, but this SDK is version 0.1.0'],
      [null, 'did not report a version'],
      ['', 'did not report a version'],
    ] as const) {
      const w = world({ reported });
      expect(() => loadVerifiedNativeModule(w.env, undefined)).toThrow(text);
      expect(w.loads).toHaveLength(1);
    }
  });

  it('a loader failure is reported without detail beyond a code', () => {
    const w = world();
    w.env = {
      ...w.env,
      load: () => {
        throw Object.assign(new Error('secret detail'), { code: 'ERR_DLOPEN_FAILED' });
      },
    };
    expect(() => loadVerifiedNativeModule(w.env, undefined)).toThrow(
      /could not be loaded \(ERR_DLOPEN_FAILED\)$/,
    );
  });
});
