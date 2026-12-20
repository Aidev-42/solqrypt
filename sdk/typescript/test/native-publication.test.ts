/**
 * Tests of the fail-closed publication of the local native build (scripts/native-publication.mjs,
 * milestone M4.2.1b phase 2).
 *
 * The publication runs on the real file system of a temporary fake repository, with Cargo, strip
 * and the host detection replaced by functions. No shell script is involved, so every test here
 * also runs on Windows. The "addons" are SYNTHETIC fixtures with a minimal ELF x86-64 or PE x64
 * header followed by a marker; they are not loadable libraries. The real build is exercised by
 * `npm run build:node` in the regression gates.
 */
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { parseManifest } from '../src/native/integrity.js';
import { STUB_ELF_HEADER, prepareFakeRepository } from './helpers/native-build-stub.js';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const SCRIPTS = join(ROOT, 'scripts');
const SDK_VERSION = '0.1.0';

type Fs = Record<string, (...args: never[]) => unknown>;

interface BuildOptions {
  root: string;
  profile: 'release' | 'debug';
  platform: string;
  arch: string;
  hostTarget: () => string;
  readHostTriple: () => string;
  compilerOverridden: () => boolean;
  plan: () => string[];
  requireStrip: () => string;
  runCargo: (args: string[]) => void;
  cargoTargetDirectory: () => string;
  runStrip: (args: string[]) => void;
  fs?: Fs;
  io?: Record<string, unknown>;
  log?: (text: string) => void;
  checkpoint?: (step: string) => void;
  isProcessAlive?: (pid: number) => boolean | undefined;
  pid?: number;
}

interface BuildResult {
  destination: string;
  manifestPath?: string;
  targetId?: string;
  size?: number;
  sha256?: string;
}

interface PublicationModule {
  runNativeBuild(options: BuildOptions): BuildResult;
  PreflightRefusal: new (...args: never[]) => Error;
  BuildAttemptFailure: new (...args: never[]) => Error;
  defaultPublicationFs: Fs;
  artifactTargetProblem(header: Buffer, targetId: string): string | undefined;
  nativeBuildPaths(options: { root: string; platform: string; arch: string }): {
    manifest: string;
    destination: string;
    backup: string;
    lock: string;
    staging: string;
    quarantine: string;
  };
}

interface ManifestModule {
  buildManifest(options: {
    sdkVersion: string;
    channel: string;
    targets: { id: string; file: string }[];
  }): unknown;
  serializeManifest(manifest: unknown): string;
  nodeFileIo: Record<string, (...args: never[]) => unknown>;
}

let publication: PublicationModule;
let generator: ManifestModule;
let workspace = '';
let root = '';
let cargoTarget = '';
let counter = 0;

/** Synthetic PE x64 header: MZ, e_lfanew = 0x40, "PE\0\0", machine 0x8664. */
function peHeader(): Buffer {
  const header = Buffer.alloc(0x48);
  header.write('MZ', 0, 'latin1');
  header.writeUInt32LE(0x40, 0x3c);
  header.write('PE\0\0', 0x40, 'latin1');
  header.writeUInt16LE(0x8664, 0x44);
  return header;
}

function addonBytes(platform: string, marker: string): Buffer {
  const header = platform === 'win32' ? peHeader() : STUB_ELF_HEADER;
  return Buffer.concat([header, Buffer.from(marker, 'utf8')]);
}

const LIBRARY: Record<string, string> = {
  linux: 'libsolqrypt_node.so',
  win32: 'solqrypt_node.dll',
  darwin: 'libsolqrypt_node.dylib',
};

function sha256(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

interface Run {
  result?: BuildResult;
  error?: Error;
  calls: string[];
  logs: string[];
}

/**
 * Runs the publication for a fake host. `overrides` replaces any option; by default Linux x64
 * glibc, release, strip appends ":STRIPPED", Cargo writes a synthetic addon with `marker`.
 */
function build(
  overrides: Partial<BuildOptions> & { marker?: string; cargoFails?: boolean } = {},
): Run {
  const { marker = `BUILT-${String((counter += 1))}`, cargoFails = false, ...options } = overrides;
  const platform = options.platform ?? 'linux';
  const profile = options.profile ?? 'release';
  const calls: string[] = [];
  const logs: string[] = [];
  const run: Run = { calls, logs };
  try {
    run.result = publication.runNativeBuild({
      root,
      profile,
      platform,
      arch: 'x64',
      hostTarget: () => (platform === 'win32' ? 'win32-x64-msvc' : 'linux-x64-gnu'),
      readHostTriple: () => {
        calls.push('rustc');
        return 'x86_64-pc-windows-msvc';
      },
      compilerOverridden: () => false,
      plan: () => {
        calls.push('plan');
        return ['build'];
      },
      requireStrip: () => {
        calls.push('strip --version');
        return 'GNU strip (stub)';
      },
      runCargo: () => {
        calls.push('cargo');
        if (cargoFails) {
          throw new Error('cargo failed (injected)');
        }
        const output = join(cargoTarget, profile, LIBRARY[platform] ?? 'unknown');
        mkdirSync(dirname(output), { recursive: true });
        writeFileSync(output, addonBytes(platform, marker));
      },
      cargoTargetDirectory: () => cargoTarget,
      runStrip: (args) => {
        calls.push('strip');
        const [, , output, input] = args;
        writeFileSync(
          String(output),
          Buffer.concat([readFileSync(String(input)), Buffer.from(':STRIPPED')]),
        );
      },
      log: (text) => logs.push(text),
      ...options,
    });
  } catch (error) {
    run.error = error as Error;
  }
  return run;
}

function paths(platform = 'linux') {
  return publication.nativeBuildPaths({ root, platform, arch: 'x64' });
}

/** A previous, successfully published build (addon and local manifest). */
function publishPrevious(platform = 'linux'): { addon: Buffer; manifest: Buffer } {
  const run = build({ platform, marker: 'PREVIOUS' });
  expect(run.error).toBeUndefined();
  return {
    addon: readFileSync(paths(platform).destination),
    manifest: readFileSync(paths(platform).manifest),
  };
}

/** The state required after any failed attempt: nothing published, nothing staged, no lock. */
function expectNothingPublished(platform = 'linux') {
  const p = paths(platform);
  expect(existsSync(p.destination)).toBe(false);
  expect(existsSync(p.manifest)).toBe(false);
  expect(existsSync(p.staging) ? readdirSync(p.staging) : []).toEqual([]);
  expect(existsSync(p.lock)).toBe(false);
}

function releaseManifestText(): string {
  const dir = join(workspace, `release-fixtures-${String((counter += 1))}`);
  mkdirSync(dir);
  writeFileSync(join(dir, 'linux.node'), addonBytes('linux', 'RELEASE-LINUX'));
  writeFileSync(join(dir, 'win.node'), addonBytes('win32', 'RELEASE-WIN'));
  return generator.serializeManifest(
    generator.buildManifest({
      sdkVersion: SDK_VERSION,
      channel: 'release',
      targets: [
        { id: 'linux-x64-gnu', file: join(dir, 'linux.node') },
        { id: 'win32-x64-msvc', file: join(dir, 'win.node') },
      ],
    }),
  );
}

beforeAll(async () => {
  publication = (await import(
    pathToFileURL(join(SCRIPTS, 'native-publication.mjs')).href
  )) as PublicationModule;
  generator = (await import(
    pathToFileURL(join(SCRIPTS, 'native-manifest.mjs')).href
  )) as ManifestModule;
  workspace = mkdtempSync(join(tmpdir(), 'solqrypt-publication-'));
});

afterAll(() => {
  rmSync(workspace, { recursive: true, force: true });
});

beforeEach(() => {
  counter += 1;
  root = join(workspace, `repo-${String(counter)}`);
  prepareFakeRepository(root, SCRIPTS);
  cargoTarget = join(root, 'cargo-target');
});

describe('successful local publication', () => {
  it('Linux release: publishes the stripped addon and a local manifest that pins it exactly', () => {
    const run = build({ marker: 'NEW' });
    expect(run.error).toBeUndefined();
    const p = paths();
    const published = readFileSync(p.destination);
    expect(published).toEqual(
      Buffer.concat([addonBytes('linux', 'NEW'), Buffer.from(':STRIPPED')]),
    );
    expect(run.calls).toEqual(['plan', 'strip --version', 'cargo', 'strip']);

    const manifestBytes = readFileSync(p.manifest);
    // The SDK validator (TypeScript) accepts it as a canonical local manifest of this version.
    const parsed = parseManifest(manifestBytes, { sdkVersion: SDK_VERSION, channel: 'local' });
    expect(parsed.ok, parsed.ok ? '' : parsed.problem).toBe(true);
    if (parsed.ok) {
      expect(parsed.manifest.targets).toEqual([
        {
          id: 'linux-x64-gnu',
          packageName: '@solqrypt/sdk-native-linux-x64-gnu',
          file: 'solqrypt-node.node',
          size: published.length,
          sha256: sha256(published),
        },
      ]);
    }
    expect(run.result).toMatchObject({
      targetId: 'linux-x64-gnu',
      size: published.length,
      sha256: sha256(published),
    });
    expect(existsSync(p.staging)).toBe(false);
    expect(existsSync(p.lock)).toBe(false);
  });

  it('debug: no stripping, the debug addon is pinned in a local manifest for the host target', () => {
    const run = build({ profile: 'debug', marker: 'DEBUG' });
    expect(run.error).toBeUndefined();
    expect(run.calls).toEqual(['plan', 'cargo']);
    const published = readFileSync(paths().destination);
    expect(published).toEqual(addonBytes('linux', 'DEBUG'));
    const parsed = parseManifest(readFileSync(paths().manifest), {
      sdkVersion: SDK_VERSION,
      channel: 'local',
    });
    expect(parsed.ok && parsed.manifest.targets[0]?.sha256).toBe(sha256(published));
  });

  it('Windows (simulated): a PE x64 addon from x86_64-pc-windows-msvc is pinned as win32-x64-msvc', () => {
    const run = build({ platform: 'win32', marker: 'WIN' });
    expect(run.error).toBeUndefined();
    expect(run.calls).toContain('rustc');
    expect(run.calls).not.toContain('strip');
    const parsed = parseManifest(readFileSync(paths('win32').manifest), {
      sdkVersion: SDK_VERSION,
      channel: 'local',
    });
    expect(parsed.ok && parsed.manifest.targets.map((entry) => entry.id)).toEqual([
      'win32-x64-msvc',
    ]);
  });

  it('moves the previous addon out of the SDK and replaces the previous local manifest', () => {
    const previous = publishPrevious();
    const run = build({ marker: 'SECOND' });
    expect(run.error).toBeUndefined();
    expect(readFileSync(paths().backup)).toEqual(previous.addon);
    expect(readFileSync(paths().manifest)).not.toEqual(previous.manifest);
  });

  it('never reuses digests from an existing local manifest', () => {
    // A valid local manifest whose digest pins other bytes: the build must pin the new file.
    const other = join(workspace, `other-${String(counter)}.node`);
    writeFileSync(other, addonBytes('linux', 'SOMETHING ELSE'));
    const stale = generator.serializeManifest(
      generator.buildManifest({
        sdkVersion: SDK_VERSION,
        channel: 'local',
        targets: [{ id: 'linux-x64-gnu', file: other }],
      }),
    );
    writeFileSync(paths().manifest, stale);
    const run = build({ marker: 'FRESH' });
    expect(run.error).toBeUndefined();
    const published = readFileSync(paths().destination);
    const parsed = parseManifest(readFileSync(paths().manifest), { sdkVersion: SDK_VERSION });
    expect(parsed.ok && parsed.manifest.targets[0]?.sha256).toBe(sha256(published));
    expect(readFileSync(paths().manifest, 'utf8')).not.toBe(stale);
  });
});

describe('exact host-target binding', () => {
  it('refuses to pin an addon that is not a binary of the host target', () => {
    publishPrevious();
    // Host says win32-x64-msvc, but the build produced an ELF file.
    const run = build({ hostTarget: () => 'win32-x64-msvc' });
    expect(run.error).toBeInstanceOf(publication.BuildAttemptFailure);
    expect(run.error?.message).toContain('cannot be pinned for win32-x64-msvc');
    expectNothingPublished();
  });

  it.each([
    [Buffer.from('\u007fELF\u0001\u0001', 'latin1'), 'linux-x64-gnu'],
    [Buffer.concat([STUB_ELF_HEADER.subarray(0, 18), Buffer.from([0xb7, 0x00])]), 'linux-x64-gnu'],
    [Buffer.from('MZ'), 'win32-x64-msvc'],
    [
      (() => {
        const header = peHeader();
        header.writeUInt16LE(0xaa64, 0x44);
        return header;
      })(),
      'win32-x64-msvc',
    ],
  ])(
    'artifactTargetProblem rejects a header of another class or machine (%#)',
    (header, target) => {
      expect(publication.artifactTargetProblem(header, target)).toBeDefined();
    },
  );

  it('accepts exactly the ELF x86-64 and PE x64 headers', () => {
    expect(publication.artifactTargetProblem(STUB_ELF_HEADER, 'linux-x64-gnu')).toBeUndefined();
    expect(publication.artifactTargetProblem(peHeader(), 'win32-x64-msvc')).toBeUndefined();
    expect(publication.artifactTargetProblem(peHeader(), 'linux-x64-gnu')).toBeDefined();
  });

  it.each([
    ['another Rust host', { readHostTriple: () => 'x86_64-pc-windows-gnu' }],
    ['a compiler override', { compilerOverridden: () => true }],
  ])(
    'Windows with %s: the addon is built but not pinned, and the old manifest is gone',
    (_name, extra) => {
      publishPrevious('win32');
      const run = build({ platform: 'win32', ...extra });
      expect(run.error).toBeUndefined();
      expect(existsSync(paths('win32').destination)).toBe(true);
      expect(existsSync(paths('win32').manifest)).toBe(false);
      expect(run.result?.manifestPath).toBeUndefined();
      expect(run.logs.join('\n')).toMatch(/No local integrity manifest was written/);
    },
  );

  it('a host without a supported target: built as before, never mislabelled', () => {
    const run = build({
      hostTarget: () => {
        throw new Error('this Linux host does not use glibc; only glibc is supported');
      },
    });
    expect(run.error).toBeUndefined();
    expect(existsSync(paths().manifest)).toBe(false);
    expect(run.logs.join('\n')).toContain('does not use glibc');
  });
});

describe('preflight refusals change nothing', () => {
  function expectUntouched(before: { addon: Buffer; manifest: Buffer }, run: Run) {
    expect(run.error).toBeInstanceOf(publication.PreflightRefusal);
    expect(run.calls).toEqual([]);
    expect(readFileSync(paths().destination)).toEqual(before.addon);
    expect(readFileSync(paths().manifest)).toEqual(before.manifest);
    expect(existsSync(paths().backup)).toBe(false);
    expect(existsSync(paths().lock)).toBe(false);
    // Refused by the preflight itself, not by the later invalidation: not even the quarantine
    // directory was created.
    expect(existsSync(paths().quarantine)).toBe(false);
    expect(run.error?.message).not.toContain('appeared after the preflight');
  }

  it('an existing release manifest is never overwritten, converted or removed', () => {
    const release = releaseManifestText();
    const addon = addonBytes('linux', 'INSTALLED');
    mkdirSync(dirname(paths().destination), { recursive: true });
    writeFileSync(paths().destination, addon);
    writeFileSync(paths().manifest, release);
    const run = build();
    expect(run.error?.message).toMatch(/release integrity manifest.*never overwrites/s);
    expectUntouched({ addon, manifest: Buffer.from(release) }, run);
  });

  it.each<[string, () => Buffer]>([
    ['garbage', () => Buffer.from('not a manifest')],
    ['an empty file', () => Buffer.alloc(0)],
    [
      'a byte-order mark',
      () => Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(releaseManifestText())]),
    ],
    [
      'a non-canonical local manifest',
      () => Buffer.from(releaseManifestText().replace('"channel": "release"', '"channel":"local"')),
    ],
    [
      'an ambiguous channel',
      () => Buffer.from(releaseManifestText().replace('"release"', '"Release"')),
    ],
    ['a file above the size bound', () => Buffer.alloc(16_385, 0x20)],
  ])('a malformed existing manifest (%s) is refused, not treated as local', (_name, content) => {
    const addon = addonBytes('linux', 'INSTALLED');
    mkdirSync(dirname(paths().destination), { recursive: true });
    writeFileSync(paths().destination, addon);
    const manifest = content();
    writeFileSync(paths().manifest, manifest);
    const run = build();
    expect(run.error?.message).toMatch(/not treated as a local manifest/);
    expectUntouched({ addon, manifest }, run);
  });

  it('a directory in place of the manifest is refused', () => {
    mkdirSync(paths().manifest, { recursive: true });
    const run = build();
    expect(run.error).toBeInstanceOf(publication.PreflightRefusal);
    expect(run.calls).toEqual([]);
  });

  it('a concurrent build (held lock) is refused; the lock and the installation are untouched', () => {
    const before = publishPrevious();
    mkdirSync(dirname(paths().lock), { recursive: true });
    writeFileSync(paths().lock, `${JSON.stringify({ pid: 999_999, started: 'earlier' })}\n`);
    const run = build({ isProcessAlive: () => false });
    expect(run.error).toBeInstanceOf(publication.PreflightRefusal);
    expect(run.error?.message).toContain('holds the lock');
    expect(run.error?.message).toContain('no longer running');
    expect(run.calls).toEqual([]);
    expect(readFileSync(paths().destination)).toEqual(before.addon);
    expect(readFileSync(paths().manifest)).toEqual(before.manifest);
    expect(existsSync(paths().lock)).toBe(true);
  });

  it('two overlapping attempts cannot both publish: the second is refused while the first runs', () => {
    let inner: Run | undefined;
    const outer = build({
      marker: 'OUTER',
      checkpoint: (step) => {
        if (step === 'cargo' && inner === undefined) {
          inner = build({ marker: 'INNER' });
        }
      },
    });
    expect(inner?.error).toBeInstanceOf(publication.PreflightRefusal);
    expect(outer.error).toBeUndefined();
    const published = readFileSync(paths().destination);
    expect(published.includes(Buffer.from('OUTER'))).toBe(true);
    const parsed = parseManifest(readFileSync(paths().manifest), { sdkVersion: SDK_VERSION });
    expect(parsed.ok && parsed.manifest.targets[0]?.sha256).toBe(sha256(published));
  });
});

describe('failed attempts leave no addon and no manifest at the destination', () => {
  it('a failed Cargo build with a previous addon and manifest present', () => {
    const previous = publishPrevious();
    // The Cargo output of the previous build is still there: it must not be published.
    const run = build({ cargoFails: true });
    expect(run.error).toBeInstanceOf(publication.BuildAttemptFailure);
    expect(run.error?.message).toContain('cargo failed (injected)');
    expect(run.error?.message).toContain(paths().backup);
    expectNothingPublished();
    expect(readFileSync(paths().backup)).toEqual(previous.addon);
  });

  it('a failure before the invalidation leaves the previous, consistent pair untouched', () => {
    const previous = publishPrevious();
    const run = build({
      checkpoint: (step) => {
        if (step === 'invalidate') {
          throw new Error('injected failure at invalidate');
        }
      },
    });
    // Revision 2: nothing was changed, so this is reported as a refusal, not as a started build.
    expect(run.error).toBeInstanceOf(publication.PreflightRefusal);
    expect(run.error?.message).toContain('stopped before it changed any file');
    expect(run.error?.message).not.toContain('is absent');
    expect(run.calls).toEqual([]);
    expect(readFileSync(paths().destination)).toEqual(previous.addon);
    expect(readFileSync(paths().manifest)).toEqual(previous.manifest);
    expect(existsSync(paths().lock)).toBe(false);
  });

  it('a failure after the manifest was removed leaves the previous addon unpinned', () => {
    const previous = publishPrevious();
    const run = build({
      checkpoint: (step) => {
        if (step === 'preserve') {
          throw new Error('injected failure at preserve');
        }
      },
    });
    expect(run.error).toBeInstanceOf(publication.BuildAttemptFailure);
    expect(existsSync(paths().manifest)).toBe(false);
    expect(readFileSync(paths().destination)).toEqual(previous.addon);
    expect(existsSync(paths().lock)).toBe(false);
  });

  it.each([
    'plan',
    'cargo',
    'stage',
    'check-target',
    'digest',
    'write-manifest',
    'publish-addon',
    'verify-addon',
    'publish-manifest',
    'verify-publication',
  ])('a failure injected before step %s', (failing) => {
    const previous = publishPrevious();
    const run = build({
      checkpoint: (step) => {
        if (step === failing) {
          throw new Error(`injected failure at ${step}`);
        }
      },
    });
    expect(run.error).toBeInstanceOf(publication.BuildAttemptFailure);
    expect(run.error?.message).toContain(`injected failure at ${failing}`);
    expectNothingPublished();
    expect(readFileSync(paths().backup)).toEqual(previous.addon);
  });

  it('a failed strip that leaves a partial file', () => {
    publishPrevious();
    const run = build({
      runStrip: (args) => {
        writeFileSync(String(args[2]), 'HALF');
        throw new Error('strip failed (injected)');
      },
    });
    expect(run.error?.message).toContain('strip failed (injected)');
    expectNothingPublished();
  });

  it('a failed copy into the staging directory (debug)', () => {
    publishPrevious();
    const fs = { ...publication.defaultPublicationFs };
    fs['copyArtifact'] = (source: string, destination: string) => {
      if (source.startsWith(cargoTarget)) {
        throw new Error('copy failed (injected)');
      }
      copyFileSync(source, destination);
    };
    const run = build({ profile: 'debug', fs });
    expect(run.error?.message).toContain('copy failed (injected)');
    expectNothingPublished();
  });

  it('a staged file that changes between the two digest passes', () => {
    publishPrevious();
    const real = generator.nodeFileIo as Record<string, (...args: unknown[]) => unknown>;
    const opened = new Map<number, { path: string; passes: number }>();
    const io = {
      ...real,
      open: (path: unknown) => {
        const descriptor = real['open']?.(path) as number;
        opened.set(descriptor, { path: String(path), passes: 0 });
        return descriptor;
      },
      read: (
        descriptor: number,
        buffer: Buffer,
        offset: number,
        length: number,
        position: number,
      ) => {
        const count = real['read']?.(descriptor, buffer, offset, length, position) as number;
        const file = opened.get(descriptor);
        if (file !== undefined && position === 0) {
          file.passes += 1;
        }
        // The second pass over the staged candidate sees other bytes of the same size.
        if (
          file?.path.includes('solqrypt-native-staging') === true &&
          file.path.endsWith('.node') &&
          file.passes === 2 &&
          position === 0 &&
          count > 0
        ) {
          buffer[offset + count - 1] = (buffer[offset + count - 1] ?? 0) ^ 0xff;
        }
        return count;
      },
    };
    const run = build({ io });
    expect(run.error?.message).toMatch(/changed while it was read/);
    expectNothingPublished();
  });

  it('a failed manifest publication removes the addon that was already published', () => {
    publishPrevious();
    const fs = { ...publication.defaultPublicationFs };
    fs['linkSync'] = (existing: string, link: string) => {
      if (link.endsWith('native-integrity.json')) {
        throw new Error('manifest link failed (injected)');
      }
      linkSync(existing, link);
    };
    const run = build({ fs });
    expect(run.error?.message).toContain('manifest link failed (injected)');
    expectNothingPublished();
  });

  it('an addon changed after its manifest was published fails the final verification', () => {
    publishPrevious();
    const run = build({
      checkpoint: (step) => {
        if (step === 'verify-publication') {
          writeFileSync(paths().destination, Buffer.from('tampered'), { flag: 'a' });
        }
      },
    });
    expect(run.error?.message).toMatch(/does not match its local manifest \(verify-publication\)/);
    expectNothingPublished();
  });

  it('a file that appears at the destination during the build is never paired with a manifest', () => {
    publishPrevious();
    const foreign = addonBytes('linux', 'FOREIGN');
    const run = build({
      checkpoint: (step) => {
        if (step === 'publish-addon') {
          writeFileSync(paths().destination, foreign);
        }
      },
    });
    expect(run.error).toBeInstanceOf(publication.BuildAttemptFailure);
    // The foreign file was not written by this attempt and is left for the user to inspect, but
    // no manifest was published for it.
    expect(readFileSync(paths().destination)).toEqual(foreign);
    expect(existsSync(paths().manifest)).toBe(false);
    expect(existsSync(paths().lock)).toBe(false);
  });

  it('reports a cleanup that failed and asks for manual removal', () => {
    publishPrevious();
    const fs = { ...publication.defaultPublicationFs };
    const realRm = publication.defaultPublicationFs['rmSync'] as (...args: unknown[]) => void;
    let failed = false;
    fs['rmSync'] = (target: string, options: unknown) => {
      if (failed && target === paths().destination) {
        throw new Error('cleanup failed (injected)');
      }
      realRm(target, options);
    };
    const run = build({
      fs,
      checkpoint: (step) => {
        if (step === 'verify-addon') {
          failed = true;
          throw new Error('verification failed (injected)');
        }
      },
    });
    expect(run.error?.message).toContain('Cleaning up failed');
    expect(run.error?.message).toContain('remove');
    expect(existsSync(paths().manifest)).toBe(false);
  });

  it('removes outputs staged by an interrupted earlier build', () => {
    const leftover = join(paths().staging, 'build-interrupted');
    mkdirSync(leftover, { recursive: true });
    writeFileSync(join(leftover, 'solqrypt-node.linux-x64.node'), 'OLD STAGED');
    const run = build();
    expect(run.error).toBeUndefined();
    expect(existsSync(paths().staging)).toBe(false);
  });
});

describe('P2-F03: a release manifest is never replaced or deleted by a local build', () => {
  it('a release manifest created at the invalidation step (exclusive creation) is left in place', () => {
    // The reviewer's reproduction: no manifest at the preflight, a release manifest appears
    // before the invalidation, and the build continues.
    const addon = addonBytes('linux', 'INSTALLED-UNPINNED');
    mkdirSync(dirname(paths().destination), { recursive: true });
    writeFileSync(paths().destination, addon);
    const release = releaseManifestText();
    const run = build({
      checkpoint: (step) => {
        if (step === 'invalidate') {
          writeFileSync(paths().manifest, release, { flag: 'wx' });
        }
      },
    });
    expect(run.error).toBeInstanceOf(publication.PreflightRefusal);
    expect(run.error?.message).toMatch(
      /release integrity manifest.*left in place.*Nothing was changed/s,
    );
    expect(readFileSync(paths().manifest, 'utf8')).toBe(release);
    expect(readFileSync(paths().destination)).toEqual(addon);
    expect(run.calls).toEqual([]);
    expect(existsSync(paths().lock)).toBe(false);
    expect(existsSync(paths().quarantine) ? readdirSync(paths().quarantine) : []).toEqual([]);
  });

  it('a release manifest that appears after the local one was moved aside is never replaced', () => {
    publishPrevious();
    const release = releaseManifestText();
    const run = build({
      checkpoint: (step) => {
        if (step === 'classify-moved-manifest') {
          writeFileSync(paths().manifest, release, { flag: 'wx' });
        }
      },
    });
    expect(run.error).toBeInstanceOf(publication.BuildAttemptFailure);
    expect(readFileSync(paths().manifest, 'utf8')).toBe(release);
    expect(run.error?.message).toContain(
      `${paths().manifest} is present; it was not written by this build.`,
    );
    expect(existsSync(paths().destination)).toBe(false);
    expect(existsSync(paths().lock)).toBe(false);
  });

  it('a release manifest that appears while Cargo runs is never replaced', () => {
    publishPrevious();
    const release = releaseManifestText();
    const run = build({
      checkpoint: (step) => {
        if (step === 'cargo') {
          writeFileSync(paths().manifest, release, { flag: 'wx' });
        }
      },
    });
    expect(run.error).toBeInstanceOf(publication.BuildAttemptFailure);
    expect(readFileSync(paths().manifest, 'utf8')).toBe(release);
    expect(existsSync(paths().destination)).toBe(false);
  });

  it('a release manifest that cannot be put back is kept in the quarantine and reported', () => {
    const release = releaseManifestText();
    const run = build({
      checkpoint: (step) => {
        if (step === 'invalidate') {
          writeFileSync(paths().manifest, release, { flag: 'wx' });
        }
        if (step === 'classify-moved-manifest') {
          writeFileSync(paths().manifest, 'another file', { flag: 'wx' });
        }
      },
    });
    expect(run.error).toBeInstanceOf(publication.PreflightRefusal);
    const kept = /so it is kept at (\S+\.json)\./.exec(run.error?.message ?? '')?.[1] ?? '';
    expect(readFileSync(kept, 'utf8')).toBe(release);
    expect(readFileSync(paths().manifest, 'utf8')).toBe('another file');
  });

  it('an invalid file that appears before the invalidation is put back, not deleted', () => {
    const run = build({
      checkpoint: (step) => {
        if (step === 'invalidate') {
          writeFileSync(paths().manifest, 'not a manifest', { flag: 'wx' });
        }
      },
    });
    expect(run.error).toBeInstanceOf(publication.PreflightRefusal);
    expect(readFileSync(paths().manifest, 'utf8')).toBe('not a manifest');
  });

  it('reports truthfully when the previous local manifest was removed but the addon stayed', () => {
    const previous = publishPrevious();
    const run = build({
      checkpoint: (step) => {
        if (step === 'preserve') {
          throw new Error('injected failure at preserve');
        }
      },
    });
    expect(run.error).toBeInstanceOf(publication.BuildAttemptFailure);
    expect(run.error?.message).toContain(
      `${paths().destination} is present, but it was not written by this build`,
    );
    expect(run.error?.message).toContain('the previous local manifest was removed');
    expect(readFileSync(paths().destination)).toEqual(previous.addon);
  });
});

/** A child process that runs a publication in `root` with stub programs (see the source). */
const CHILD_BUILD = `
import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
const [script, root, marker, mode, sleepMs] = process.argv.slice(2);
const pub = await import(pathToFileURL(script).href);
const elf = Buffer.alloc(20); elf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]); elf.writeUInt16LE(62, 18);
const cargo = join(root, 'cargo-target-' + marker);
try {
  const result = pub.runNativeBuild({
    root, profile: 'debug', platform: 'linux', arch: 'x64',
    hostTarget: () => 'linux-x64-gnu', readHostTriple: () => 'none', compilerOverridden: () => false,
    plan: () => [], requireStrip: () => 'stub', runStrip: () => {},
    runCargo: () => {
      if (Number(sleepMs) > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Number(sleepMs));
      mkdirSync(join(cargo, 'debug'), { recursive: true });
      const output = join(cargo, 'debug', 'libsolqrypt_node.so');
      if (mode === 'cargo-fifo') spawnSync('mkfifo', [output]);
      else writeFileSync(output, Buffer.concat([elf, Buffer.from(marker)]));
    },
    cargoTargetDirectory: () => cargo, log: () => {},
  });
  console.log(JSON.stringify({ ok: true, sha256: result.sha256 }));
} catch (error) {
  console.log(JSON.stringify({ ok: false, kind: error.constructor.name, message: error.message }));
}
`;

interface ChildOutcome {
  ok: boolean;
  kind?: string;
  message?: string;
  sha256?: string;
}

function childScript(): string {
  const file = join(workspace, 'child-build.mjs');
  writeFileSync(file, CHILD_BUILD);
  return file;
}

function runChildBuild(marker: string, mode = 'normal', sleepMs = 0): ChildOutcome {
  const result = spawnSync(
    process.execPath,
    [
      childScript(),
      join(root, 'scripts', 'native-publication.mjs'),
      root,
      marker,
      mode,
      String(sleepMs),
    ],
    { encoding: 'utf8', timeout: 20_000 },
  );
  expect((result.error as NodeJS.ErrnoException | undefined)?.code).not.toBe('ETIMEDOUT');
  return JSON.parse(result.stdout) as ChildOutcome;
}

function startChildBuild(marker: string, sleepMs: number): Promise<ChildOutcome> {
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      [
        childScript(),
        join(root, 'scripts', 'native-publication.mjs'),
        root,
        marker,
        'normal',
        String(sleepMs),
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    );
    let output = '';
    child.stdout.on('data', (chunk: Buffer) => {
      output += chunk.toString('utf8');
    });
    child.on('error', reject);
    child.on('close', () => {
      try {
        resolve(JSON.parse(output) as ChildOutcome);
      } catch (error) {
        reject(error instanceof Error ? error : new Error(String(error)));
      }
    });
  });
}

function generateIntoSdk(): { status: number | null; stderr: string } {
  const dir = join(workspace, `generator-fixtures-${String((counter += 1))}`);
  mkdirSync(dir);
  writeFileSync(join(dir, 'linux.node'), addonBytes('linux', 'RELEASE'));
  writeFileSync(join(dir, 'win.node'), addonBytes('win32', 'RELEASE'));
  const result = spawnSync(
    process.execPath,
    [
      join(root, 'scripts', 'native-manifest.mjs'),
      'generate',
      '--channel',
      'release',
      '--target',
      `linux-x64-gnu=${join(dir, 'linux.node')}`,
      '--target',
      `win32-x64-msvc=${join(dir, 'win.node')}`,
      '--out',
      paths().manifest,
    ],
    { encoding: 'utf8', timeout: 20_000 },
  );
  return { status: result.status, stderr: result.stderr };
}

async function waitForFile(file: string, timeoutMs = 10_000): Promise<void> {
  const start = Date.now();
  while (!existsSync(file)) {
    if (Date.now() - start > timeoutMs) {
      throw new Error(`timed out waiting for ${file}`);
    }
    await new Promise((done) => setTimeout(done, 20));
  }
}

describe('P2-F03: real concurrency between processes (cooperative integrity lock)', () => {
  it('two concurrent builds: exactly one publishes, the other is refused; the pair is consistent', async () => {
    const [first, second] = await Promise.all([
      startChildBuild('FIRST', 1500),
      startChildBuild('SECOND', 1500),
    ]);
    const outcomes = [first, second];
    expect(outcomes.filter((outcome) => outcome.ok)).toHaveLength(1);
    const refused = outcomes.find((outcome) => !outcome.ok);
    expect(refused?.kind).toBe('PreflightRefusal');
    expect(refused?.message).toContain('holds the lock');
    const published = readFileSync(paths().destination);
    const parsed = parseManifest(readFileSync(paths().manifest), { sdkVersion: SDK_VERSION });
    expect(parsed.ok && parsed.manifest.targets[0]?.sha256).toBe(sha256(published));
    expect(existsSync(paths().lock)).toBe(false);
  }, 30_000);

  it('release generation into the SDK manifest is refused while a build runs', async () => {
    const building = startChildBuild('BUILDING', 2500);
    await waitForFile(paths().lock);
    const generated = generateIntoSdk();
    expect(generated.status).toBe(1);
    expect(generated.stderr).toContain('holds the lock');
    const outcome = await building;
    expect(outcome.ok).toBe(true);
    const parsed = parseManifest(readFileSync(paths().manifest), { sdkVersion: SDK_VERSION });
    expect(parsed.ok && parsed.manifest.channel).toBe('local');
  }, 30_000);

  it('a build is refused while another writer holds the lock; then the release manifest wins', () => {
    mkdirSync(dirname(paths().lock), { recursive: true });
    writeFileSync(
      paths().lock,
      `${JSON.stringify({ pid: process.pid, purpose: 'manifest generation (release)' })}\n`,
    );
    const refused = runChildBuild('WHILE-LOCKED');
    expect(refused.ok).toBe(false);
    expect(refused.message).toContain('holds the lock');
    expect(generateIntoSdk().status).toBe(1);
    expect(existsSync(paths().manifest)).toBe(false);
    rmSync(paths().lock);

    const generated = generateIntoSdk();
    expect(generated.status, generated.stderr).toBe(0);
    expect(existsSync(paths().lock)).toBe(false);
    const release = readFileSync(paths().manifest, 'utf8');
    const after = runChildBuild('AFTER-RELEASE');
    expect(after.ok).toBe(false);
    expect(after.message).toContain('is a release integrity manifest');
    expect(readFileSync(paths().manifest, 'utf8')).toBe(release);
  }, 30_000);

  it('the generator never overwrites an existing SDK manifest', () => {
    expect(build().error).toBeUndefined();
    const before = readFileSync(paths().manifest, 'utf8');
    const generated = generateIntoSdk();
    expect(generated.status).toBe(1);
    expect(generated.stderr).toContain('refusing to overwrite');
    expect(readFileSync(paths().manifest, 'utf8')).toBe(before);
  });
});

describe.skipIf(process.platform === 'win32')(
  'P2-F02: special files in the publication (real FIFOs, child processes)',
  () => {
    it('a FIFO at the addon destination is refused before anything changes', () => {
      mkdirSync(dirname(paths().destination), { recursive: true });
      expect(spawnSync('mkfifo', [paths().destination]).status).toBe(0);
      const outcome = runChildBuild('DEST-FIFO');
      expect(outcome.ok).toBe(false);
      expect(outcome.kind).toBe('PreflightRefusal');
      expect(outcome.message).toContain('exists but is not a regular file');
    });

    it('a FIFO at the previous-addon location is refused before anything changes', () => {
      publishPrevious();
      mkdirSync(dirname(paths().backup), { recursive: true });
      expect(spawnSync('mkfifo', [paths().backup]).status).toBe(0);
      const outcome = runChildBuild('BACKUP-FIFO');
      expect(outcome.kind).toBe('PreflightRefusal');
      expect(outcome.message).toContain('exists but is not a regular file');
      expect(existsSync(paths().manifest)).toBe(true);
    });

    it('a FIFO as the Cargo output fails the attempt without blocking, nothing is published', () => {
      const outcome = runChildBuild('CARGO-FIFO', 'cargo-fifo');
      expect(outcome.kind).toBe('BuildAttemptFailure');
      expect(outcome.message).toContain('is not a regular file');
      expectNothingPublished();
    });

    it('a FIFO in place of the SDK manifest is refused without blocking', () => {
      expect(spawnSync('mkfifo', [paths().manifest]).status).toBe(0);
      const outcome = runChildBuild('MANIFEST-FIFO');
      expect(outcome.kind).toBe('PreflightRefusal');
      expect(outcome.message).toContain('not treated as a local manifest');
    });
  },
);

describe('P2-F02: a special Cargo output, simulated (every platform)', () => {
  it('is refused before it is read, and nothing is published', () => {
    const real = generator.nodeFileIo as Record<string, (...args: unknown[]) => unknown>;
    const special = new Set<number>();
    let reads = 0;
    const io = {
      ...real,
      open: (path: unknown) => {
        const descriptor = real['open']?.(path) as number;
        if (String(path).startsWith(cargoTarget)) {
          special.add(descriptor);
        }
        return descriptor;
      },
      fstat: (descriptor: number) => {
        const stats = real['fstat']?.(descriptor) as object;
        return special.has(descriptor)
          ? Object.assign(Object.create(Object.getPrototypeOf(stats) as object) as object, stats, {
              isFile: () => false,
            })
          : stats;
      },
      read: (descriptor: number, ...rest: unknown[]) => {
        if (special.has(descriptor)) {
          reads += 1;
        }
        return real['read']?.(descriptor, ...rest);
      },
    };
    publishPrevious();
    for (const profile of ['debug', 'release'] as const) {
      reads = 0;
      const run = build({ profile, io });
      expect(run.error).toBeInstanceOf(publication.BuildAttemptFailure);
      expect(run.error?.message).toContain('is not a regular file');
      expect(reads).toBe(0);
      // A release build never hands the special file to strip (which could block on it).
      expect(run.calls).not.toContain('strip');
      expectNothingPublished();
    }
  });
});

describe('P2-F04: a truncated or altered staged copy never receives a local manifest', () => {
  it.each<[string, (bytes: Buffer) => Buffer]>([
    ['truncated to 1,024 bytes', (bytes) => bytes.subarray(0, 1024)],
    [
      'altered at the same size',
      (bytes) => {
        const copy = Buffer.from(bytes);
        copy[copy.length - 1] = (copy[copy.length - 1] ?? 0) ^ 0xff;
        return copy;
      },
    ],
  ])('a copy %s that reports success fails the build; nothing is published', (_name, damage) => {
    publishPrevious();
    const fs = { ...publication.defaultPublicationFs };
    fs['copyArtifact'] = (from: string, to: string) => {
      const damaged = damage(readFileSync(from));
      writeFileSync(to, damaged, { flag: 'wx' });
      return readFileSync(from).length; // reports the full size, as the defect did
    };
    const run = build({ profile: 'debug', fs, marker: 'X'.repeat(4000) });
    expect(run.error).toBeInstanceOf(publication.BuildAttemptFailure);
    expect(run.error?.message).toContain('does not match the Cargo output');
    expectNothingPublished();
  });
});
