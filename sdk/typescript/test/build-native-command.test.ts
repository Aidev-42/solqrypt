/**
 * Tests of the Cargo command line used by scripts/build-node-addon.mjs.
 *
 * Part 1 checks scripts/native-build-command.mjs on its own: `/Brepro` is passed only for a
 * release build on a Rust host that links with MSVC, only after `--` (so only to the addon
 * crate), and never through RUSTFLAGS / CARGO_ENCODED_RUSTFLAGS. Windows hosts are simulated by
 * passing `platform` and a host triple; no Windows build is involved.
 * It also checks the host-only policy: a Cargo build target (environment or configuration file)
 * is refused before anything is built, on every platform, and a Windows release build refuses a
 * compiler override. Configuration files are simulated in memory.
 * Part 2 runs a copy of the real build script against stub `cargo` and `rustc` programs and
 * shows that, outside Windows, the release command is unchanged and `rustc` is not consulted,
 * and that a configured build target stops the build before Cargo runs, so a stale artifact is
 * never copied to the SDK.
 * Part 2 uses shell stubs and is skipped on Windows.
 */
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path, { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import {
  STUB_ELF_PRINTF,
  hostWritesLocalManifest,
  prepareFakeRepository,
} from './helpers/native-build-stub.js';

type Env = Record<string, string | undefined>;

interface CommandModule {
  PACKAGE: string;
  MSVC_REPRODUCIBLE_LINK_FLAGS: readonly string[];
  hostTripleFromVersionOutput(text: string): string;
  usesMsvcLinker(triple: string): boolean;
  nativeCargoArguments(options: {
    profile: string;
    platform: string;
    readHostTriple: () => string;
  }): string[];
  cargoConfigFiles(options: { root: string; cargoHome: string; pathApi?: typeof path }): string[];
  configKeyReason(text: string, key: string): string | undefined;
  planNativeBuild(options: {
    root: string;
    profile: string;
    platform: string;
    env: Env;
    readHostTriple: () => string;
    pathApi?: typeof path;
    home?: string;
    cargoHome?: string;
    exists?: (file: string) => boolean;
    readText?: (file: string) => string;
  }): string[];
}

interface RemapModule {
  remappedCargoEnvironment(options: { root: string; env: Env; platform: string }): Env;
}

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const SCRIPTS = join(ROOT, 'scripts');

let command: CommandModule;
let remap: RemapModule;
beforeAll(async () => {
  command = (await import(
    pathToFileURL(join(SCRIPTS, 'native-build-command.mjs')).href
  )) as CommandModule;
  remap = (await import(pathToFileURL(join(SCRIPTS, 'remap-paths.mjs')).href)) as RemapModule;
});

const PLAIN_RELEASE = ['build', '-p', 'solqrypt-node', '--locked', '--release'];
const PLAIN_DEBUG = ['build', '-p', 'solqrypt-node', '--locked'];
const MSVC_RELEASE = [
  'rustc',
  '-p',
  'solqrypt-node',
  '--locked',
  '--release',
  '--',
  '-C',
  'link-arg=/Brepro',
];

const fixedHost = (triple: string) => vi.fn(() => triple);

describe('reading the host triple from `rustc -vV`', () => {
  const output = [
    'rustc 1.97.0 (2d8144b78 2026-07-07)',
    'binary: rustc',
    'commit-hash: 2d8144b7880597b6e6d3dfd63a9a9efae3f533d3',
    'commit-date: 2026-07-07',
    'host: x86_64-pc-windows-msvc',
    'release: 1.97.0',
    'LLVM version: 22.1.6',
    '',
  ];

  it('reads the host line (LF line endings)', () => {
    expect(command.hostTripleFromVersionOutput(output.join('\n'))).toBe('x86_64-pc-windows-msvc');
  });

  it('reads the host line (CRLF line endings, as printed on Windows)', () => {
    expect(command.hostTripleFromVersionOutput(output.join('\r\n'))).toBe('x86_64-pc-windows-msvc');
  });

  it.each([
    ['empty output', ''],
    ['no host line', 'rustc 1.97.0\nrelease: 1.97.0\n'],
    ['empty host value', 'rustc 1.97.0\nhost: \nrelease: 1.97.0\n'],
    ['host only inside another line', 'rustc 1.97.0\nnot-a-host: x86_64-pc-windows-msvc\n'],
  ])('refuses %s', (_name, text) => {
    expect(() => command.hostTripleFromVersionOutput(text)).toThrow(/host:/);
  });
});

describe('which Rust targets use the MSVC linker', () => {
  it.each([
    ['x86_64-pc-windows-msvc', true],
    ['aarch64-pc-windows-msvc', true],
    ['i686-pc-windows-msvc', true],
    ['x86_64-pc-windows-gnu', false],
    ['x86_64-pc-windows-gnullvm', false],
    ['x86_64-unknown-linux-gnu', false],
    ['aarch64-apple-darwin', false],
    ['wasm32-unknown-unknown', false],
  ])('%s -> %s', (triple, expected) => {
    expect(command.usesMsvcLinker(triple)).toBe(expected);
  });
});

describe('the cargo command line', () => {
  it('Windows, MSVC host, release: cargo rustc with /Brepro for the addon crate only', () => {
    const readHostTriple = fixedHost('x86_64-pc-windows-msvc');
    const args = command.nativeCargoArguments({
      profile: 'release',
      platform: 'win32',
      readHostTriple,
    });
    expect(args).toEqual(MSVC_RELEASE);
    expect(readHostTriple).toHaveBeenCalledTimes(1);
    // Exactly one separator; the linker option appears only after it.
    expect(args.filter((value) => value === '--')).toHaveLength(1);
    const separator = args.indexOf('--');
    expect(args.slice(0, separator).join(' ')).not.toMatch(/Brepro|link-arg/);
    expect(args.slice(separator + 1)).toEqual(['-C', 'link-arg=/Brepro']);
  });

  it('Windows, ARM64 MSVC host, release: same command', () => {
    const args = command.nativeCargoArguments({
      profile: 'release',
      platform: 'win32',
      readHostTriple: fixedHost('aarch64-pc-windows-msvc'),
    });
    expect(args).toEqual(MSVC_RELEASE);
  });

  it('Windows, MSVC host, debug: unchanged, and the host is not consulted', () => {
    const readHostTriple = fixedHost('x86_64-pc-windows-msvc');
    expect(
      command.nativeCargoArguments({ profile: 'debug', platform: 'win32', readHostTriple }),
    ).toEqual(PLAIN_DEBUG);
    expect(readHostTriple).not.toHaveBeenCalled();
  });

  it.each(['x86_64-pc-windows-gnu', 'x86_64-pc-windows-gnullvm'])(
    'Windows, %s host, release: plain cargo build, no /Brepro',
    (triple) => {
      expect(
        command.nativeCargoArguments({
          profile: 'release',
          platform: 'win32',
          readHostTriple: fixedHost(triple),
        }),
      ).toEqual(PLAIN_RELEASE);
    },
  );

  it.each(['linux', 'darwin'])(
    '%s, release and debug: unchanged, and the host is not consulted',
    (platform) => {
      const readHostTriple = fixedHost('x86_64-pc-windows-msvc');
      expect(
        command.nativeCargoArguments({ profile: 'release', platform, readHostTriple }),
      ).toEqual(PLAIN_RELEASE);
      expect(command.nativeCargoArguments({ profile: 'debug', platform, readHostTriple })).toEqual(
        PLAIN_DEBUG,
      );
      expect(readHostTriple).not.toHaveBeenCalled();
    },
  );

  it('stops when the host cannot be determined on Windows (no silent fallback)', () => {
    const readHostTriple = vi.fn((): string => {
      throw new Error('rustc failed');
    });
    expect(() =>
      command.nativeCargoArguments({ profile: 'release', platform: 'win32', readHostTriple }),
    ).toThrow('rustc failed');
  });

  it('refuses an unknown profile', () => {
    expect(() =>
      command.nativeCargoArguments({
        profile: 'bench',
        platform: 'win32',
        readHostTriple: fixedHost('x86_64-pc-windows-msvc'),
      }),
    ).toThrow(/profile/);
  });

  it('returns a new array each time and keeps the shared option list frozen', () => {
    const options = {
      profile: 'release',
      platform: 'win32',
      readHostTriple: fixedHost('x86_64-pc-windows-msvc'),
    };
    const first = command.nativeCargoArguments(options);
    first.push('--changed');
    expect(command.nativeCargoArguments(options)).toEqual(MSVC_RELEASE);
    expect(Object.isFrozen(command.MSVC_REPRODUCIBLE_LINK_FLAGS)).toBe(true);
  });
});

describe('/Brepro stays out of the Rust flags and out of the WebAssembly build', () => {
  let cargoHome = '';
  beforeAll(() => {
    cargoHome = mkdtempSync(join(tmpdir(), 'solqrypt-native-home-'));
  });
  afterAll(() => {
    rmSync(cargoHome, { recursive: true, force: true });
  });

  it.each(['win32', 'linux'])(
    'the composed Cargo environment for %s carries only the remapping',
    (platform) => {
      const env = remap.remappedCargoEnvironment({
        root: ROOT,
        env: { CARGO_HOME: cargoHome },
        platform,
      });
      const encoded = env['CARGO_ENCODED_RUSTFLAGS'] ?? '';
      expect(encoded).not.toMatch(/Brepro|link-arg/);
      expect(env['RUSTFLAGS']).toBeUndefined();
    },
  );

  it.each(['build-wasm.mjs', 'remap-paths.mjs'])('%s does not mention /Brepro', (name) => {
    const source = readFileSync(join(SCRIPTS, name), 'utf8');
    expect(source).not.toMatch(/Brepro/);
    expect(source).not.toMatch(/native-build-command/);
  });

  it('native-build-command.mjs contains no home directory, user name or drive-letter path', () => {
    const source = readFileSync(join(SCRIPTS, 'native-build-command.mjs'), 'utf8');
    expect(source).not.toMatch(/\/(home|root|Users)\//i);
    expect(source).not.toMatch(/[A-Za-z]:\\\\?Users/i);
    expect(source).not.toMatch(/claude|alema/i);
  });
});

// Simulated file system for the configuration lookup (POSIX paths).
const FAKE_ROOT = '/w/repo';
const FAKE_HOME = '/h/.cargo';
function files(contents: Record<string, string>, unreadable: string[] = []) {
  return {
    exists: (file: string) => file in contents || unreadable.includes(file),
    readText: (file: string) => {
      if (unreadable.includes(file)) {
        throw new Error('EACCES');
      }
      const text = contents[file];
      if (text === undefined) {
        throw new Error('ENOENT');
      }
      return text;
    },
  };
}
function plan(
  options: {
    profile?: string;
    platform?: string;
    env?: Env;
    contents?: Record<string, string>;
    unreadable?: string[];
    host?: string;
  } = {},
) {
  const readHostTriple = vi.fn(() => options.host ?? 'x86_64-pc-windows-msvc');
  const run = () =>
    command.planNativeBuild({
      root: FAKE_ROOT,
      profile: options.profile ?? 'release',
      platform: options.platform ?? 'win32',
      env: options.env ?? {},
      readHostTriple,
      pathApi: path.posix,
      cargoHome: FAKE_HOME,
      ...files(options.contents ?? {}, options.unreadable ?? []),
    });
  return { run, readHostTriple };
}

describe('host-only policy: a configured Cargo build target is refused', () => {
  it('reproduction: MSVC host with CARGO_BUILD_TARGET=x86_64-pc-windows-gnu is refused, no /Brepro', () => {
    const { run, readHostTriple } = plan({ env: { CARGO_BUILD_TARGET: 'x86_64-pc-windows-gnu' } });
    expect(run).toThrow(/built for the Rust host only.*environment variable CARGO_BUILD_TARGET/s);
    expect(readHostTriple).not.toHaveBeenCalled();
  });

  it('is refused even when the configured target equals the host (Cargo still changes the output folder)', () => {
    const { run } = plan({ env: { CARGO_BUILD_TARGET: 'x86_64-pc-windows-msvc' } });
    expect(run).toThrow(/<triple>/);
  });

  it('matches the variable name without regard to case (Windows environment)', () => {
    expect(plan({ env: { cargo_build_target: 'x' } }).run).toThrow(/cargo_build_target/);
  });

  it.each([
    ['linux', 'release'],
    ['linux', 'debug'],
    ['darwin', 'release'],
    ['win32', 'debug'],
  ])('applies on %s (%s) as well', (platform, profile) => {
    expect(plan({ platform, profile, env: { CARGO_BUILD_TARGET: 'x' } }).run).toThrow(/host only/);
  });

  it.each([
    ['[build] table', '[build]\ntarget = "x86_64-pc-windows-gnu"\n'],
    ['dotted key', 'build.target = "x86_64-pc-windows-gnu"\n'],
    ['dotted key with spaces', 'build . target = "x86_64-pc-windows-gnu"\n'],
    ['quoted key', '[build]\n"target" = "x86_64-pc-windows-gnu"\n'],
    ['single-quoted dotted key', "'build'.'target' = 'x86_64-pc-windows-gnu'\n"],
    ['inline table', 'build = { jobs = 2, target = "x86_64-pc-windows-gnu" }\n'],
    ['list of targets', '[build]\ntarget = ["a", "b"]\n'],
    ['CRLF line endings', '[build]\r\ntarget = "x86_64-pc-windows-gnu"\r\n'],
  ])('refuses %s in the repository configuration', (_name, text) => {
    const { run, readHostTriple } = plan({
      contents: { '/w/repo/.cargo/config.toml': text },
    });
    expect(run).toThrow(/\/w\/repo\/\.cargo\/config\.toml \(it sets target\)/);
    expect(readHostTriple).not.toHaveBeenCalled();
  });

  it.each([
    '/w/repo/.cargo/config',
    '/w/.cargo/config.toml',
    '/.cargo/config.toml',
    '/h/.cargo/config.toml',
    '/h/.cargo/config',
  ])('finds the setting in %s (parent directories and CARGO_HOME, as Cargo does)', (file) => {
    expect(plan({ contents: { [file]: '[build]\ntarget = "x"\n' } }).run).toThrow(file);
  });

  it('refuses a TOML escape that could spell the key', () => {
    const text = '[build]\n"t\\u0061rget" = "x86_64-pc-windows-gnu"\n';
    expect(plan({ contents: { '/w/repo/.cargo/config.toml': text } }).run).toThrow(
      /escape sequence that could spell target/,
    );
  });

  it('refuses a configuration that includes other files', () => {
    expect(
      plan({ contents: { '/w/repo/.cargo/config.toml': 'include = "more.toml"\n' } }).run,
    ).toThrow(/includes other configuration files/);
  });

  it('refuses a configuration file that cannot be read', () => {
    expect(plan({ unreadable: ['/h/.cargo/config.toml'] }).run).toThrow(/could not be read/);
  });

  it('allows settings that do not choose a build target', () => {
    const text = [
      '# target = "x86_64-pc-windows-gnu" (a comment)',
      '[build]',
      'target-dir = "out"',
      'jobs = 4',
      '[target.x86_64-pc-windows-msvc]',
      'linker = "lld-link"',
      `[target.'cfg(target_os = "windows")']`,
      'runner = "wine"',
      '[env]',
      'TARGET_NAME = "demo"',
      '',
    ].join('\n');
    const { run, readHostTriple } = plan({ contents: { '/w/repo/.cargo/config.toml': text } });
    expect(run()).toEqual(MSVC_RELEASE);
    expect(readHostTriple).toHaveBeenCalledTimes(1);
  });

  it('returns the unchanged command when nothing is configured', () => {
    expect(plan().run()).toEqual(MSVC_RELEASE);
    expect(plan({ host: 'x86_64-pc-windows-gnu' }).run()).toEqual(PLAIN_RELEASE);
    expect(plan({ platform: 'linux' }).run()).toEqual(PLAIN_RELEASE);
    expect(plan({ platform: 'linux', profile: 'debug' }).run()).toEqual(PLAIN_DEBUG);
  });

  it('does not change the environment it is given', () => {
    const env = Object.freeze({ CARGO_BUILD_TARGET: 'x', PATH: '/bin' });
    expect(plan({ env }).run).toThrow();
    expect(env).toEqual({ CARGO_BUILD_TARGET: 'x', PATH: '/bin' });
  });

  it('looks up the configuration files in the order Cargo does, also with Windows paths', () => {
    expect(
      command.cargoConfigFiles({
        root: 'C:\\work\\repo',
        cargoHome: 'C:\\cargo',
        pathApi: path.win32,
      }),
    ).toEqual([
      'C:\\work\\repo\\.cargo\\config.toml',
      'C:\\work\\repo\\.cargo\\config',
      'C:\\work\\.cargo\\config.toml',
      'C:\\work\\.cargo\\config',
      'C:\\.cargo\\config.toml',
      'C:\\.cargo\\config',
      'C:\\cargo\\config.toml',
      'C:\\cargo\\config',
    ]);
  });

  it.each([
    ['target-dir = "x"', undefined],
    ['target_os = "x"', undefined],
    ['xtarget = "x"', undefined],
    ['target = "x"', 'it sets target'],
    ['  target   =   "x"', 'it sets target'],
  ])('configKeyReason(%j)', (text, expected) => {
    expect(command.configKeyReason(text, 'target')).toBe(expected);
  });
});

describe('Windows release: a compiler override is refused, because the host decides /Brepro', () => {
  it.each([
    ['RUSTC', { RUSTC: 'C:\\other\\rustc.exe' }],
    ['rustc (lower case)', { rustc: 'C:\\other\\rustc.exe' }],
    ['CARGO_BUILD_RUSTC', { CARGO_BUILD_RUSTC: 'C:\\other\\rustc.exe' }],
  ])('environment variable %s', (_name, env) => {
    const { run, readHostTriple } = plan({ env });
    expect(run).toThrow(/another compiler/);
    expect(readHostTriple).not.toHaveBeenCalled();
  });

  it.each([
    ['[build] table', '[build]\nrustc = "C:/other/rustc.exe"\n'],
    ['dotted key', 'build.rustc = "C:/other/rustc.exe"\n'],
  ])('configuration file: %s', (_name, text) => {
    expect(plan({ contents: { '/h/.cargo/config.toml': text } }).run).toThrow(
      /another compiler.*it sets rustc/s,
    );
  });

  it('allows RUSTC_WRAPPER and rustc-wrapper, which keep the same compiler', () => {
    const { run } = plan({
      env: { RUSTC_WRAPPER: 'sccache' },
      contents: { '/h/.cargo/config.toml': '[build]\nrustc-wrapper = "sccache"\n' },
    });
    expect(run()).toEqual(MSVC_RELEASE);
  });

  it.each([
    ['win32', 'debug'],
    ['linux', 'release'],
    ['darwin', 'release'],
  ])('does not apply on %s (%s), where the host is not consulted', (platform, profile) => {
    const { run, readHostTriple } = plan({ platform, profile, env: { RUSTC: '/other/rustc' } });
    expect(run).not.toThrow();
    expect(readHostTriple).not.toHaveBeenCalled();
  });
});

// Part 2: the real script against stub programs.
const STUB_CARGO = `#!/bin/sh
case "$1" in
  metadata)
    printf '{"target_directory":"%s"}' "$STUB_TARGET"
    exit 0
    ;;
  build|rustc)
    {
      printf 'ARGS=%s\\n' "$*"
      printf 'ENCODED=%s\\n' "$(printf '%s' "$CARGO_ENCODED_RUSTFLAGS" | tr '\\037' '|')"
    } >> "$STUB_LOG"
    mkdir -p "$STUB_TARGET/release" "$STUB_TARGET/debug"
    # Synthetic addons: an ELF x86-64 header prefix and a marker (see helpers/native-build-stub.ts).
    for name in libsolqrypt_node.so libsolqrypt_node.dylib solqrypt_node.dll; do
      printf '${STUB_ELF_PRINTF}STUB' > "$STUB_TARGET/release/$name"
      printf '${STUB_ELF_PRINTF}STUB' > "$STUB_TARGET/debug/$name"
    done
    exit 0
    ;;
esac
exit 1
`;
// A rustc that records that it was called and fails: outside Windows it must never be needed.
const STUB_RUSTC = `#!/bin/sh
printf 'RUSTC_CALLED=%s\\n' "$*" >> "$STUB_LOG"
exit 1
`;

const STUB_STRIP = `#!/bin/sh
# Stands in for GNU strip: reports a GNU version and writes its input followed by a marker to the
# -o output (arguments: --strip-all -o <output> <input>), so that the ELF header stays in front.
if [ "$1" = "--version" ]; then
  echo "GNU strip (GNU Binutils) 2.42"
  exit 0
fi
{ cat "$4"; printf ':STRIPPED'; } > "$3"
`;

describe.skipIf(process.platform === 'win32')(
  'build-node-addon.mjs, run against stub cargo and rustc',
  () => {
    let workspace = '';
    let fakeRoot = '';
    let log = '';

    beforeAll(() => {
      workspace = realpathSync(mkdtempSync(join(tmpdir(), 'solqrypt-native-')));
      fakeRoot = join(workspace, 'repo');
      prepareFakeRepository(fakeRoot, SCRIPTS);
      mkdirSync(join(workspace, 'bin'));
      writeFileSync(join(workspace, 'bin', 'cargo'), STUB_CARGO);
      writeFileSync(join(workspace, 'bin', 'rustc'), STUB_RUSTC);
      writeFileSync(join(workspace, 'bin', 'strip'), STUB_STRIP);
      chmodSync(join(workspace, 'bin', 'strip'), 0o755);
      chmodSync(join(workspace, 'bin', 'cargo'), 0o755);
      chmodSync(join(workspace, 'bin', 'rustc'), 0o755);
      mkdirSync(join(workspace, 'cargo-home'));
      log = join(workspace, 'calls.log');
    });

    afterAll(() => {
      rmSync(workspace, { recursive: true, force: true });
    });

    function run(args: string[] = [], extra: Env = {}) {
      writeFileSync(log, '');
      const env: Env = {
        PATH: `${join(workspace, 'bin')}${path.delimiter}${process.env['PATH'] ?? ''}`,
        HOME: workspace,
        CARGO_HOME: join(workspace, 'cargo-home'),
        STUB_TARGET: join(workspace, 'target'),
        STUB_LOG: log,
        ...extra,
      };
      const result = spawnSync(
        process.execPath,
        [join(fakeRoot, 'scripts', 'build-node-addon.mjs'), ...args],
        { cwd: workspace, env, encoding: 'utf8' },
      );
      const lines = readFileSync(log, 'utf8').split('\n');
      return { result, lines };
    }

    it('release: the same cargo build command as before, with the remapping, and no rustc call', () => {
      const { result, lines } = run();
      expect(result.status, result.stderr).toBe(0);
      expect(lines).toContain('ARGS=build -p solqrypt-node --locked --release');
      expect(lines.some((line) => line.startsWith('RUSTC_CALLED='))).toBe(false);
      const encoded = lines.find((line) => line.startsWith('ENCODED=')) ?? '';
      expect(encoded).toContain('--remap-path-prefix=');
      expect(encoded).not.toMatch(/Brepro/);
      expect(
        existsSync(
          join(
            fakeRoot,
            'sdk',
            'typescript',
            'native',
            `solqrypt-node.${process.platform}-${process.arch}.node`,
          ),
        ),
      ).toBe(true);
      // Phase 2: the build pins the addon in a local manifest where the host has a target.
      expect(existsSync(join(fakeRoot, 'sdk', 'typescript', 'native-integrity.json'))).toBe(
        hostWritesLocalManifest(),
      );
    });

    it('debug: unchanged, and no rustc call', () => {
      const { result, lines } = run(['--debug']);
      expect(result.status, result.stderr).toBe(0);
      expect(lines).toContain('ARGS=build -p solqrypt-node --locked');
      expect(lines.some((line) => line.startsWith('RUSTC_CALLED='))).toBe(false);
    });
    const destination = () =>
      join(
        fakeRoot,
        'sdk',
        'typescript',
        'native',
        `solqrypt-node.${process.platform}-${process.arch}.node`,
      );

    function prepareStaleArtifact() {
      // An artifact left by an earlier host build, where the script copies from.
      mkdirSync(join(workspace, 'target', 'release'), { recursive: true });
      writeFileSync(join(workspace, 'target', 'release', 'libsolqrypt_node.so'), 'STALE');
      rmSync(destination(), { force: true });
    }

    it('stale artifact: build.target in the repository configuration stops the build before cargo', () => {
      prepareStaleArtifact();
      const config = join(fakeRoot, '.cargo', 'config.toml');
      mkdirSync(join(fakeRoot, '.cargo'), { recursive: true });
      writeFileSync(config, '[build]\ntarget = "x86_64-unknown-linux-gnu"\n');
      try {
        const { result, lines } = run();
        expect(result.status).not.toBe(0);
        expect(result.stderr).toMatch(/built for the Rust host only/);
        expect(result.stderr).toContain(config);
        // Cargo never ran, and the stale file was not copied into the SDK.
        expect(lines.some((line) => line.startsWith('ARGS='))).toBe(false);
        expect(existsSync(destination())).toBe(false);
      } finally {
        rmSync(join(fakeRoot, '.cargo'), { recursive: true, force: true });
      }
    });

    it('stale artifact: CARGO_BUILD_TARGET stops the build before cargo, for release and debug', () => {
      for (const args of [[], ['--debug']]) {
        prepareStaleArtifact();
        mkdirSync(join(workspace, 'target', 'debug'), { recursive: true });
        writeFileSync(join(workspace, 'target', 'debug', 'libsolqrypt_node.so'), 'STALE');
        const { result, lines } = run(args, { CARGO_BUILD_TARGET: 'x86_64-unknown-linux-gnu' });
        expect(result.status).not.toBe(0);
        expect(result.stderr).toMatch(/CARGO_BUILD_TARGET/);
        expect(lines.some((line) => line.startsWith('ARGS='))).toBe(false);
        expect(existsSync(destination())).toBe(false);
      }
    });

    it('stale artifact: build.target in CARGO_HOME stops the build; an existing addon is never presented as new', () => {
      prepareStaleArtifact();
      mkdirSync(dirname(destination()), { recursive: true });
      writeFileSync(destination(), 'PREVIOUS');
      const config = join(workspace, 'cargo-home', 'config.toml');
      writeFileSync(config, 'build.target = "x86_64-unknown-linux-gnu"\n');
      try {
        const { result, lines } = run();
        expect(result.status).not.toBe(0);
        expect(result.stderr).toContain(config);
        expect(lines.some((line) => line.startsWith('ARGS='))).toBe(false);
        // Every build attempt moves the earlier addon out of the SDK before the policy checks
        // (scripts/native-publication.mjs; before phase 2 only Linux release builds did), so the
        // failed build leaves the destination empty.
        expect(existsSync(destination())).toBe(false);
        const kept = join(
          fakeRoot,
          'target',
          'solqrypt-previous-addon',
          `solqrypt-node.${process.platform}-${process.arch}.node`,
        );
        expect(readFileSync(kept, 'utf8')).toBe('PREVIOUS');
        expect(result.stderr).toContain(kept);
      } finally {
        rmSync(config, { force: true });
        rmSync(join(fakeRoot, 'target'), { recursive: true, force: true });
      }
    });

    it('after the setting is removed, the build runs again', () => {
      const { result, lines } = run();
      expect(result.status, result.stderr).toBe(0);
      expect(lines).toContain('ARGS=build -p solqrypt-node --locked --release');
    });
  },
);
