/**
 * Tests of the post-link stripping of the Linux native addon (scripts/linux-strip.mjs) and of
 * how scripts/build-node-addon.mjs uses it.
 *
 * Part 1 checks the module on its own: when stripping applies, the GNU strip requirement, the
 * strip arguments, moving the previous addon out of the SDK, and writing the stripped addon
 * through a temporary file. File operations run in a throw-away directory.
 * Part 2 runs a copy of the real build script against stub `cargo` and `strip` programs and
 * checks every failure path: after a failed Linux release build the SDK destination is empty and
 * the previous addon is kept outside the SDK. It uses shell stubs and is skipped on Windows; the
 * stripping itself is only done on Linux, so on macOS the script tests check the unchanged path.
 * Real artifacts are checked by native-artifact.test.ts.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path, { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  STUB_ELF_HEADER,
  STUB_ELF_PRINTF,
  hostWritesLocalManifest,
  prepareFakeRepository,
} from './helpers/native-build-stub.js';

type Env = Record<string, string | undefined>;

interface StripModule {
  STRIP_PROGRAM: string;
  linuxStripApplies(options: { platform: string; profile: string }): boolean;
  isGnuStrip(versionText: string): boolean;
  stripArguments(input: string, output: string): string[];
  previousAddonPath(root: string, destination: string, pathApi?: typeof path): string;
  requireGnuStrip(run: (args: string[]) => string): string;
  preservePreviousAddon(options: { destination: string; backup: string }): string | undefined;
  installStrippedAddon(options: {
    source: string;
    destination: string;
    runStrip: (args: string[]) => unknown;
  }): void;
  failureNotice(options: { destination: string; preserved?: string; backup?: string }): string;
}

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const SCRIPTS = join(ROOT, 'scripts');

let strip: StripModule;
beforeAll(async () => {
  strip = (await import(pathToFileURL(join(SCRIPTS, 'linux-strip.mjs')).href)) as StripModule;
});

describe('when stripping applies', () => {
  it.each([
    ['linux', 'release', true],
    ['linux', 'debug', false],
    ['win32', 'release', false],
    ['darwin', 'release', false],
  ])('%s %s -> %s', (platform, profile, expected) => {
    expect(strip.linuxStripApplies({ platform, profile })).toBe(expected);
  });
});

describe('the GNU strip requirement', () => {
  it.each([
    ['GNU strip (GNU Binutils for Ubuntu) 2.42\nCopyright (C) 2024\n', true],
    ['GNU strip (GNU Binutils) 2.41\r\n', true],
    ['\n  GNU strip version 2.38\n', true],
    ['llvm-strip, compatible with GNU strip\nUbuntu LLVM version 18.1.3\n', false],
    ['GNU objcopy (GNU Binutils) 2.42\n', false],
    ['strip version 1.0 (BSD)\n', false],
    ['', false],
  ])('isGnuStrip(%j) -> %s', (text, expected) => {
    expect(strip.isGnuStrip(text)).toBe(expected);
  });

  it('returns the version line of GNU strip', () => {
    expect(strip.requireGnuStrip(() => 'GNU strip (GNU Binutils) 2.42\nCopyright\n')).toBe(
      'GNU strip (GNU Binutils) 2.42',
    );
  });

  it('a strip that cannot be run is reported with the binutils requirement', () => {
    const missing = () => {
      throw Object.assign(new Error('spawnSync strip ENOENT'), { code: 'ENOENT' });
    };
    expect(() => strip.requireGnuStrip(missing)).toThrow(
      /GNU strip \(GNU binutils\) is required.*ENOENT.*binutils package/s,
    );
  });

  it('another strip program is refused, not used', () => {
    expect(() =>
      strip.requireGnuStrip(() => 'llvm-strip, compatible with GNU strip\nLLVM 18\n'),
    ).toThrow(/reports "llvm-strip, compatible with GNU strip".*not used/s);
  });

  it('only asks for --version', () => {
    const run = vi.fn(() => 'GNU strip 2.42\n');
    strip.requireGnuStrip(run);
    expect(run).toHaveBeenCalledWith(['--version']);
  });
});

describe('strip arguments and locations', () => {
  it('strips everything, writes to the given output, reads the Cargo output', () => {
    expect(strip.stripArguments('/t/release/libsolqrypt_node.so', '/n/addon.node.partial')).toEqual(
      ['--strip-all', '-o', '/n/addon.node.partial', '/t/release/libsolqrypt_node.so'],
    );
  });

  it('keeps the previous addon under target/, outside the SDK', () => {
    const kept = strip.previousAddonPath(
      '/w/repo',
      '/w/repo/sdk/typescript/native/solqrypt-node.linux-x64.node',
      path.posix,
    );
    expect(kept).toBe('/w/repo/target/solqrypt-previous-addon/solqrypt-node.linux-x64.node');
    expect(kept.includes('/sdk/')).toBe(false);
  });

  it('says where the previous addon is when a build fails', () => {
    const text = strip.failureNotice({ destination: '/d/addon.node', preserved: '/p/addon.node' });
    expect(text).toMatch(/\/d\/addon\.node was not written/);
    expect(text).toMatch(/moved to \/p\/addon\.node/);
    expect(strip.failureNotice({ destination: '/d/a.node', backup: '/b/a.node' })).toMatch(
      /may be at \/b\/a\.node/,
    );
  });
});

describe('moving the previous addon and writing the stripped one (real files)', () => {
  let directory = '';
  let destination = '';
  let backup = '';
  const created: string[] = [];
  beforeEach(() => {
    directory = mkdtempSync(join(tmpdir(), 'solqrypt-strip-unit-'));
    created.push(directory);
    destination = join(directory, 'sdk', 'native', 'addon.node');
    backup = join(directory, 'target', 'previous', 'addon.node');
    mkdirSync(path.dirname(destination), { recursive: true });
  });
  afterAll(() => {
    for (const each of created) {
      rmSync(each, { recursive: true, force: true });
    }
  });

  it('moves an existing addon out of the destination', () => {
    writeFileSync(destination, 'OLD');
    expect(strip.preservePreviousAddon({ destination, backup })).toBe(backup);
    expect(existsSync(destination)).toBe(false);
    expect(readFileSync(backup, 'utf8')).toBe('OLD');
  });

  it('keeps an earlier backup when there is nothing to move', () => {
    mkdirSync(path.dirname(backup), { recursive: true });
    writeFileSync(backup, 'EARLIER');
    expect(strip.preservePreviousAddon({ destination, backup })).toBeUndefined();
    expect(readFileSync(backup, 'utf8')).toBe('EARLIER');
  });

  it('writes the stripped file through a temporary file and renames it', () => {
    const source = join(directory, 'cargo.so');
    writeFileSync(source, 'BUILT');
    const runStrip = vi.fn((args: string[]) => {
      writeFileSync(String(args[2]), `STRIPPED:${readFileSync(String(args[3]), 'utf8')}`);
    });
    strip.installStrippedAddon({ source, destination, runStrip });
    expect(runStrip).toHaveBeenCalledWith(['--strip-all', '-o', `${destination}.partial`, source]);
    expect(readFileSync(destination, 'utf8')).toBe('STRIPPED:BUILT');
    expect(existsSync(`${destination}.partial`)).toBe(false);
    expect(readFileSync(source, 'utf8')).toBe('BUILT');
  });

  it('removes a temporary file left by an interrupted earlier run', () => {
    writeFileSync(`${destination}.partial`, 'LEFTOVER');
    const source = join(directory, 'cargo.so');
    writeFileSync(source, 'BUILT');
    strip.installStrippedAddon({
      source,
      destination,
      runStrip: (args) => {
        expect(existsSync(String(args[2]))).toBe(false);
        writeFileSync(String(args[2]), 'NEW');
      },
    });
    expect(readFileSync(destination, 'utf8')).toBe('NEW');
  });

  it('a failing strip leaves no destination and no temporary file', () => {
    const runStrip = (args: string[]) => {
      writeFileSync(String(args[2]), 'HALF');
      throw new Error('strip failed');
    };
    expect(() => {
      strip.installStrippedAddon({ source: '/nowhere', destination, runStrip });
    }).toThrow('strip failed');
    expect(existsSync(destination)).toBe(false);
    expect(existsSync(`${destination}.partial`)).toBe(false);
  });

  it('a strip that reports success but writes nothing (or an empty file) is an error', () => {
    expect(() => {
      strip.installStrippedAddon({ source: '/nowhere', destination, runStrip: () => undefined });
    }).toThrow(/did not write/);
    expect(() => {
      strip.installStrippedAddon({
        source: '/nowhere',
        destination,
        runStrip: (args) => {
          writeFileSync(String(args[2]), '');
        },
      });
    }).toThrow(/did not write/);
    expect(existsSync(destination)).toBe(false);
    expect(existsSync(`${destination}.partial`)).toBe(false);
  });
});

// Part 2: the real script against stub programs.
const STUB_CARGO = `#!/bin/sh
case "$1" in
  metadata)
    printf '{"target_directory":"%s"}' "$STUB_TARGET"
    exit 0
    ;;
  build)
    printf 'CARGO=%s\\n' "$*" >> "$STUB_LOG"
    if [ -n "$STUB_CARGO_FAIL" ]; then
      exit 101
    fi
    mkdir -p "$STUB_TARGET/release" "$STUB_TARGET/debug"
    # Synthetic addons: an ELF x86-64 header prefix and a marker (see helpers/native-build-stub.ts).
    printf '${STUB_ELF_PRINTF}BUILT-RELEASE' > "$STUB_TARGET/release/libsolqrypt_node.so"
    printf '${STUB_ELF_PRINTF}BUILT-RELEASE' > "$STUB_TARGET/release/libsolqrypt_node.dylib"
    printf '${STUB_ELF_PRINTF}BUILT-DEBUG' > "$STUB_TARGET/debug/libsolqrypt_node.so"
    printf '${STUB_ELF_PRINTF}BUILT-DEBUG' > "$STUB_TARGET/debug/libsolqrypt_node.dylib"
    exit 0
    ;;
esac
exit 1
`;
// Prints STUB_STRIP_VERSION for --version; otherwise logs and copies with a trailing marker (the ELF
// header stays in front), or fails.
const STUB_STRIP = `#!/bin/sh
if [ "$1" = "--version" ]; then
  printf '%s\\n' "$STUB_STRIP_VERSION"
  exit 0
fi
printf 'STRIP=%s\\n' "$*" >> "$STUB_LOG"
if [ -n "$STUB_STRIP_FAIL" ]; then
  printf 'HALF' > "$3"
  exit 1
fi
{ cat "$4"; printf ':STRIPPED'; } > "$3"
`;

/** The synthetic addon content after the ELF header prefix. */
function body(file: string): string {
  const bytes = readFileSync(file);
  expect(bytes.subarray(0, STUB_ELF_HEADER.length).equals(STUB_ELF_HEADER)).toBe(true);
  return bytes.subarray(STUB_ELF_HEADER.length).toString('utf8');
}

describe.skipIf(process.platform === 'win32')(
  'build-node-addon.mjs with stripping, run against stub cargo and strip',
  () => {
    const linux = process.platform === 'linux';
    let workspace = '';
    let fakeRoot = '';
    let log = '';
    let withStrip = '';
    let withoutStrip = '';

    const destination = () =>
      join(
        fakeRoot,
        'sdk',
        'typescript',
        'native',
        `solqrypt-node.${process.platform}-${process.arch}.node`,
      );
    const kept = () =>
      join(
        fakeRoot,
        'target',
        'solqrypt-previous-addon',
        `solqrypt-node.${process.platform}-${process.arch}.node`,
      );

    beforeAll(() => {
      workspace = realpathSync(mkdtempSync(join(tmpdir(), 'solqrypt-strip-')));
      fakeRoot = join(workspace, 'repo');
      prepareFakeRepository(fakeRoot, SCRIPTS);
      // Two PATH variants: one with a stub strip, one with no strip at all. Both contain only the
      // programs the stubs need, so the machine's own strip cannot be found.
      withoutStrip = join(workspace, 'bin-without-strip');
      withStrip = join(workspace, 'bin-with-strip');
      for (const directory of [withoutStrip, withStrip]) {
        mkdirSync(directory);
        writeFileSync(join(directory, 'cargo'), STUB_CARGO);
        chmodSync(join(directory, 'cargo'), 0o755);
        for (const tool of ['mkdir', 'cat']) {
          const found = spawnSync('/bin/sh', ['-c', `command -v ${tool}`], { encoding: 'utf8' });
          symlinkSync(found.stdout.trim(), join(directory, tool));
        }
      }
      writeFileSync(join(withStrip, 'strip'), STUB_STRIP);
      chmodSync(join(withStrip, 'strip'), 0o755);
      mkdirSync(join(workspace, 'cargo-home'));
      log = join(workspace, 'calls.log');
    });

    afterAll(() => {
      rmSync(workspace, { recursive: true, force: true });
    });

    const manifest = () => join(fakeRoot, 'sdk', 'typescript', 'native-integrity.json');
    const staging = () => join(fakeRoot, 'target', 'solqrypt-native-staging');

    beforeEach(() => {
      rmSync(join(fakeRoot, 'sdk', 'typescript', 'native'), { recursive: true, force: true });
      rmSync(manifest(), { force: true });
      rmSync(join(fakeRoot, 'target'), { recursive: true, force: true });
      rmSync(join(workspace, 'target'), { recursive: true, force: true });
      mkdirSync(path.dirname(destination()), { recursive: true });
      writeFileSync(destination(), 'PREVIOUS');
    });

    function run(extra: Env = {}, args: string[] = [], bin = withStrip) {
      writeFileSync(log, '');
      const env: Env = {
        PATH: bin,
        HOME: workspace,
        CARGO_HOME: join(workspace, 'cargo-home'),
        STUB_TARGET: join(workspace, 'target'),
        STUB_LOG: log,
        STUB_STRIP_VERSION: 'GNU strip (GNU Binutils) 2.42',
        ...extra,
      };
      const result = spawnSync(
        process.execPath,
        [join(fakeRoot, 'scripts', 'build-node-addon.mjs'), ...args],
        { cwd: workspace, env, encoding: 'utf8' },
      );
      const lines = readFileSync(log, 'utf8').split('\n');
      return {
        result,
        cargoRan: lines.some((line) => line.startsWith('CARGO=build')),
        stripCalls: lines.filter((line) => line.startsWith('STRIP=')),
      };
    }

    /** After a failed Linux release build: nothing at the destination, the old addon kept. */
    function expectPreservedAfterFailure(stderr: string) {
      expect(existsSync(destination())).toBe(false);
      expect(existsSync(`${destination()}.partial`)).toBe(false);
      // Phase 2: no manifest and no staged output is left either.
      expect(existsSync(manifest())).toBe(false);
      expect(existsSync(staging()) ? readdirSync(staging()) : []).toEqual([]);
      expect(readFileSync(kept(), 'utf8')).toBe('PREVIOUS');
      expect(stderr).toContain(kept());
      // Revision 2: the notice reports what is actually present.
      expect(stderr).toMatch(/Nothing from this build was published/);
      expect(stderr).toContain(`${destination()} is absent.`);
    }

    it.runIf(linux)(
      'success: strips the Cargo output into the SDK; the previous addon is kept outside',
      () => {
        const { result, cargoRan, stripCalls } = run();
        expect(result.status, result.stderr).toBe(0);
        expect(cargoRan).toBe(true);
        const source = join(workspace, 'target', 'release', 'libsolqrypt_node.so');
        // Phase 2: strip writes into the staging directory outside the SDK, not next to the
        // destination; the result is published after it was pinned.
        expect(stripCalls).toHaveLength(1);
        const prefix = `STRIP=--strip-all -o ${staging()}${path.sep}build-`;
        const suffix = `${path.sep}${path.basename(destination())}.partial ${source}`;
        expect(stripCalls[0]?.startsWith(prefix)).toBe(true);
        expect(stripCalls[0]?.endsWith(suffix)).toBe(true);
        expect(body(destination())).toBe('BUILT-RELEASE:STRIPPED');
        expect(body(source)).toBe('BUILT-RELEASE');
        expect(existsSync(`${destination()}.partial`)).toBe(false);
        expect(existsSync(staging())).toBe(false);
        const pinned = JSON.parse(readFileSync(manifest(), 'utf8')) as {
          channel: string;
          targets: { id: string; size: number; sha256: string }[];
        };
        expect(pinned.channel).toBe('local');
        expect(pinned.targets).toHaveLength(1);
        expect(pinned.targets[0]?.id).toBe('linux-x64-gnu');
        expect(pinned.targets[0]?.sha256).toBe(
          createHash('sha256').update(readFileSync(destination())).digest('hex'),
        );
        expect(readFileSync(kept(), 'utf8')).toBe('PREVIOUS');
        expect(result.stdout).toMatch(/Stripping with GNU strip \(GNU Binutils\) 2\.42/);
        expect(result.stdout).toMatch(/\(stripped\)/);
      },
    );

    it.runIf(linux)('strip missing from PATH: refused before Cargo runs', () => {
      const { result, cargoRan } = run({}, [], withoutStrip);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toMatch(/GNU strip \(GNU binutils\) is required/);
      expect(cargoRan).toBe(false);
      expectPreservedAfterFailure(result.stderr);
    });

    it.runIf(linux)('a strip that is not GNU strip: refused before Cargo runs', () => {
      const { result, cargoRan, stripCalls } = run({
        STUB_STRIP_VERSION: 'llvm-strip, compatible with GNU strip',
      });
      expect(result.status).not.toBe(0);
      expect(result.stderr).toMatch(/reports "llvm-strip, compatible with GNU strip"/);
      expect(cargoRan).toBe(false);
      expect(stripCalls).toEqual([]);
      expectPreservedAfterFailure(result.stderr);
    });

    it.runIf(linux)('strip fails while stripping: no destination, no temporary file', () => {
      const { result, cargoRan, stripCalls } = run({ STUB_STRIP_FAIL: '1' });
      expect(result.status).not.toBe(0);
      expect(cargoRan).toBe(true);
      expect(stripCalls).toHaveLength(1);
      expectPreservedAfterFailure(result.stderr);
    });

    it.runIf(linux)('Cargo fails: no destination, previous addon kept', () => {
      const { result, stripCalls } = run({ STUB_CARGO_FAIL: '1' });
      expect(result.status).not.toBe(0);
      expect(stripCalls).toEqual([]);
      expectPreservedAfterFailure(result.stderr);
    });

    it.runIf(linux)(
      'a configured build target: refused, previous addon kept outside the SDK',
      () => {
        const { result, cargoRan } = run({ CARGO_BUILD_TARGET: 'x86_64-unknown-linux-gnu' });
        expect(result.status).not.toBe(0);
        expect(result.stderr).toMatch(/built for the Rust host only/);
        expect(cargoRan).toBe(false);
        expectPreservedAfterFailure(result.stderr);
      },
    );

    it.runIf(linux)('a second failure keeps the addon saved by the first', () => {
      expect(run({ STUB_CARGO_FAIL: '1' }).result.status).not.toBe(0);
      const second = run({ STUB_CARGO_FAIL: '1' });
      expect(second.result.status).not.toBe(0);
      expect(existsSync(destination())).toBe(false);
      expect(readFileSync(kept(), 'utf8')).toBe('PREVIOUS');
    });

    it('debug build: no stripping, the addon is copied and pinned, the previous one moved out', () => {
      // Before phase 2 a debug build left the previous addon in place until the copy replaced it;
      // every build attempt now moves it out of the SDK first (scripts/native-publication.mjs).
      const { result, stripCalls } = run({}, ['--debug']);
      expect(result.status, result.stderr).toBe(0);
      expect(stripCalls).toEqual([]);
      expect(body(destination())).toBe('BUILT-DEBUG');
      expect(readFileSync(kept(), 'utf8')).toBe('PREVIOUS');
      expect(existsSync(manifest())).toBe(hostWritesLocalManifest());
    });

    it.runIf(!linux)('release build on another platform: no stripping, copied as before', () => {
      const { result, stripCalls } = run();
      expect(result.status, result.stderr).toBe(0);
      expect(stripCalls).toEqual([]);
      expect(body(destination())).toBe('BUILT-RELEASE');
    });
  },
);
