/**
 * Tests of the source-path remapping used by the native and WebAssembly build scripts.
 *
 * Part 1 checks the remapping module on its own, for POSIX and Windows path conventions
 * (Windows is simulated with `path.win32`; no Windows build is involved).
 * Part 2 runs copies of the two real build scripts in a throw-away workspace against stub
 * `cargo` and `wasm-bindgen` programs that record how they were called. It proves which
 * arguments and environment reach Cargo, not that a binary is free of paths: that is checked
 * by scanning real build output, which needs a real toolchain.
 * Part 2 uses shell stubs and is skipped on Windows.
 */
import { spawnSync } from 'node:child_process';
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path, { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { STUB_ELF_PRINTF, prepareFakeRepository } from './helpers/native-build-stub.js';

type Env = Record<string, string | undefined>;
type Pair = [string, string];

interface RemapModule {
  WORKSPACE_PREFIX: string;
  REGISTRY_PREFIX: string;
  cargoHomeDirectory(env: Env, home?: string, pathApi?: typeof path, base?: string): string;
  remapPairs(options: {
    root: string;
    cargoHome: string;
    platform?: string;
    pathApi?: typeof path;
    realpath?: (directory: string) => string;
  }): Pair[];
  remapFlags(pairs: Pair[]): string[];
  configuredRustflags(options: {
    root: string;
    env: Env;
    cargoHome: string;
    pathApi?: typeof path;
    exists?: (file: string) => boolean;
    readText?: (file: string) => string;
  }): string[];
  composeRustflags(options: { env: Env; flags: string[]; configured: () => string[] }): Env;
}

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const SCRIPTS = join(ROOT, 'scripts');
const SEPARATOR = '\x1f';

let remap: RemapModule;
beforeAll(async () => {
  remap = (await import(pathToFileURL(join(SCRIPTS, 'remap-paths.mjs')).href)) as RemapModule;
});

const identity = (directory: string): string => directory;

describe('remapping pairs', () => {
  it('maps the workspace and the Cargo registry to stable, non-local prefixes (POSIX)', () => {
    const pairs = remap.remapPairs({
      root: '/work/solqrypt',
      cargoHome: '/home/dev/.cargo',
      platform: 'linux',
      pathApi: path.posix,
      realpath: identity,
    });
    expect(pairs).toEqual([
      ['/work/solqrypt', '/build/solqrypt'],
      ['/home/dev/.cargo/registry/src', '/cargo/registry/src'],
    ]);
    expect(remap.remapFlags(pairs)).toEqual([
      '--remap-path-prefix=/work/solqrypt=/build/solqrypt',
      '--remap-path-prefix=/home/dev/.cargo/registry/src=/cargo/registry/src',
    ]);
  });

  it('puts the registry rule last, so it wins when CARGO_HOME lies inside the workspace', () => {
    const pairs = remap.remapPairs({
      root: '/work/solqrypt',
      cargoHome: '/work/solqrypt/.cargo-home',
      platform: 'linux',
      pathApi: path.posix,
      realpath: identity,
    });
    expect(pairs.at(-1)).toEqual([
      '/work/solqrypt/.cargo-home/registry/src',
      '/cargo/registry/src',
    ]);
  });

  it('also remaps the resolved location of a symbolic link, and ignores a missing directory', () => {
    const links: Record<string, string> = { '/work/solqrypt': '/mnt/real/solqrypt' };
    const pairs = remap.remapPairs({
      root: '/work/solqrypt',
      cargoHome: '/home/dev/.cargo',
      platform: 'linux',
      pathApi: path.posix,
      realpath: (directory) => {
        const target = links[directory];
        if (target === undefined) {
          throw new Error('ENOENT');
        }
        return target;
      },
    });
    expect(pairs).toEqual([
      ['/work/solqrypt', '/build/solqrypt'],
      ['/mnt/real/solqrypt', '/build/solqrypt'],
      ['/home/dev/.cargo/registry/src', '/cargo/registry/src'],
    ]);
  });

  it('handles Windows paths: backslashes are kept as given and the drive letter case is covered', () => {
    const pairs = remap.remapPairs({
      root: 'C:\\Users\\dev\\solqrypt',
      cargoHome: 'C:\\Users\\dev\\.cargo',
      platform: 'win32',
      pathApi: path.win32,
      realpath: identity,
    });
    expect(pairs).toEqual([
      ['C:\\Users\\dev\\solqrypt', '/build/solqrypt'],
      ['c:\\Users\\dev\\solqrypt', '/build/solqrypt'],
      ['C:\\Users\\dev\\.cargo\\registry\\src', '/cargo/registry/src'],
      ['c:\\Users\\dev\\.cargo\\registry\\src', '/cargo/registry/src'],
    ]);
    for (const flag of remap.remapFlags(pairs)) {
      expect(flag.startsWith('--remap-path-prefix=')).toBe(true);
      expect(flag.endsWith('=/build/solqrypt') || flag.endsWith('=/cargo/registry/src')).toBe(true);
    }
  });

  it('does not add a drive-letter variant on other platforms', () => {
    const pairs = remap.remapPairs({
      root: '/work/solqrypt',
      cargoHome: '/h/.cargo',
      platform: 'linux',
      pathApi: path.posix,
      realpath: identity,
    });
    expect(pairs).toHaveLength(2);
  });

  it('refuses to remap the root of a file system', () => {
    expect(() =>
      remap.remapPairs({
        root: '/',
        cargoHome: '/h/.cargo',
        pathApi: path.posix,
        realpath: identity,
      }),
    ).toThrow(/file system root/);
    expect(() =>
      remap.remapPairs({
        root: 'C:\\',
        cargoHome: 'C:\\h\\.cargo',
        platform: 'win32',
        pathApi: path.win32,
        realpath: identity,
      }),
    ).toThrow(/file system root/);
  });
});

describe('CARGO_HOME', () => {
  it('uses CARGO_HOME when it is set and not empty', () => {
    expect(remap.cargoHomeDirectory({ CARGO_HOME: '/opt/cargo' }, '/home/dev', path.posix)).toBe(
      '/opt/cargo',
    );
    expect(
      remap.cargoHomeDirectory({ CARGO_HOME: 'D:\\cargo' }, 'C:\\Users\\dev', path.win32),
    ).toBe('D:\\cargo');
  });

  it('falls back to <home>/.cargo, as Cargo does', () => {
    expect(remap.cargoHomeDirectory({}, '/home/dev', path.posix)).toBe('/home/dev/.cargo');
    expect(remap.cargoHomeDirectory({ CARGO_HOME: '' }, '/home/dev', path.posix)).toBe(
      '/home/dev/.cargo',
    );
    expect(remap.cargoHomeDirectory({}, 'C:\\Users\\dev', path.win32)).toBe(
      'C:\\Users\\dev\\.cargo',
    );
  });
});

describe('a relative CARGO_HOME', () => {
  it('is resolved against the repository root, the working directory of cargo, not the caller', () => {
    expect(
      remap.cargoHomeDirectory(
        { CARGO_HOME: 'cache/cargo' },
        '/home/dev',
        path.posix,
        '/work/solqrypt',
      ),
    ).toBe('/work/solqrypt/cache/cargo');
    expect(
      remap.cargoHomeDirectory(
        { CARGO_HOME: '..\\cargo' },
        'C:\\Users\\dev',
        path.win32,
        'C:\\w\\repo',
      ),
    ).toBe('C:\\w\\cargo');
  });

  it('is left alone when it is absolute', () => {
    expect(
      remap.cargoHomeDirectory({ CARGO_HOME: '/opt/cargo' }, '/h', path.posix, '/work/solqrypt'),
    ).toBe('/opt/cargo');
  });

  it('gives the registry rule a source below the root, whatever directory the caller is in', () => {
    const cargoHome = remap.cargoHomeDirectory(
      { CARGO_HOME: 'cargo-home' },
      '/home/dev',
      path.posix,
      '/work/solqrypt',
    );
    const pairs = remap.remapPairs({
      root: '/work/solqrypt',
      cargoHome,
      platform: 'linux',
      pathApi: path.posix,
      realpath: identity,
    });
    expect(pairs.at(-1)).toEqual(['/work/solqrypt/cargo-home/registry/src', '/cargo/registry/src']);
  });
});

describe('no developer-specific path is written down', () => {
  it.each(['remap-paths.mjs', 'build-node-addon.mjs', 'build-wasm.mjs'])(
    '%s contains no home directory, user name or drive-letter path',
    (name) => {
      const source = readFileSync(join(SCRIPTS, name), 'utf8');
      expect(source).not.toMatch(/\/(home|root|Users)\//i);
      expect(source).not.toMatch(/[A-Za-z]:\\\\?Users/i);
      expect(source).not.toMatch(/claude|alema/i);
    },
  );
});

describe('composition with existing Rust flags', () => {
  const OURS = ['--remap-path-prefix=/a=/b'];
  const none = (): string[] => [];

  it('uses only the remapping flags when the caller has none', () => {
    const env = { PATH: '/bin', HOME: '/h' };
    const result = remap.composeRustflags({ env, flags: OURS, configured: none });
    expect(result['CARGO_ENCODED_RUSTFLAGS']).toBe('--remap-path-prefix=/a=/b');
    expect(result['PATH']).toBe('/bin');
    expect(result['HOME']).toBe('/h');
    expect(env).toEqual({ PATH: '/bin', HOME: '/h' });
  });

  it('keeps CARGO_ENCODED_RUSTFLAGS, putting the remapping first so user rules come later', () => {
    const env = { CARGO_ENCODED_RUSTFLAGS: ['-C', 'debuginfo=0', '--cfg', 'x'].join(SEPARATOR) };
    const result = remap.composeRustflags({ env, flags: OURS, configured: none });
    expect(result['CARGO_ENCODED_RUSTFLAGS']?.split(SEPARATOR)).toEqual([
      '--remap-path-prefix=/a=/b',
      '-C',
      'debuginfo=0',
      '--cfg',
      'x',
    ]);
    expect(env.CARGO_ENCODED_RUSTFLAGS.split(SEPARATOR)).toHaveLength(4);
  });

  it('carries the words of RUSTFLAGS over, because the encoded variable would otherwise hide it', () => {
    const result = remap.composeRustflags({
      env: { RUSTFLAGS: ' -C  target-cpu=native\t--cfg x ' },
      flags: OURS,
      configured: none,
    });
    expect(result['CARGO_ENCODED_RUSTFLAGS']?.split(SEPARATOR)).toEqual([
      '--remap-path-prefix=/a=/b',
      '-C',
      'target-cpu=native',
      '--cfg',
      'x',
    ]);
    expect(result['RUSTFLAGS']).toBe(' -C  target-cpu=native\t--cfg x ');
  });

  it('prefers CARGO_ENCODED_RUSTFLAGS over RUSTFLAGS, exactly as Cargo does', () => {
    const result = remap.composeRustflags({
      env: { CARGO_ENCODED_RUSTFLAGS: '-Dwarnings', RUSTFLAGS: '-C ignored' },
      flags: OURS,
      configured: none,
    });
    expect(result['CARGO_ENCODED_RUSTFLAGS']?.split(SEPARATOR)).toEqual([
      '--remap-path-prefix=/a=/b',
      '-Dwarnings',
    ]);
  });

  it('treats an empty RUSTFLAGS as set and does not look at Cargo configuration', () => {
    let asked = false;
    const result = remap.composeRustflags({
      env: { RUSTFLAGS: '' },
      flags: OURS,
      configured: () => {
        asked = true;
        return ['somewhere'];
      },
    });
    expect(asked).toBe(false);
    expect(result['CARGO_ENCODED_RUSTFLAGS']).toBe('--remap-path-prefix=/a=/b');
  });

  it('refuses to hide rustflags that live in Cargo configuration', () => {
    expect(() =>
      remap.composeRustflags({
        env: {},
        flags: OURS,
        configured: () => ['the Cargo configuration file /x/.cargo/config.toml'],
      }),
    ).toThrow(/\/x\/\.cargo\/config\.toml.*silently ignored.*RUSTFLAGS/s);
  });
});

describe('detection of rustflags in Cargo configuration (fail closed)', () => {
  const root = '/work/solqrypt';
  const cargoHome = '/home/dev/.cargo';
  const CONFIG = '/work/solqrypt/.cargo/config.toml';

  function detect(
    files: Record<string, string | Error>,
    env: Env = {},
    exists: (file: string) => boolean = (file) => file in files,
  ): string[] {
    return remap.configuredRustflags({
      root,
      env,
      cargoHome,
      pathApi: path.posix,
      exists,
      readText: (file) => {
        const content = files[file];
        if (content instanceof Error) {
          throw content;
        }
        return content ?? '';
      },
    });
  }

  it('finds [build] rustflags in the workspace, an ancestor directory or CARGO_HOME', () => {
    const build = '[build]\nrustflags = ["-C", "x"]\n';
    expect(detect({ [CONFIG]: build })).toEqual([
      `the Cargo configuration file ${CONFIG} (it mentions rustflags)`,
    ]);
    expect(detect({ '/work/.cargo/config': build })).toHaveLength(1);
    expect(detect({ '/.cargo/config.toml': build })).toHaveLength(1);
    expect(detect({ '/home/dev/.cargo/config.toml': build })).toHaveLength(1);
    expect(detect({ '/home/dev/.cargo/config': build })).toHaveLength(1);
  });

  // Every spelling below is valid TOML that Cargo reads as `build.rustflags` or
  // `target.<triple>.rustflags`; none may go unnoticed.
  it.each([
    ['a bare key under [build]', '[build]\nrustflags = ["-Dwarnings"]\n'],
    ['a double-quoted key under [build]', '[build]\n"rustflags" = ["-Dwarnings"]\n'],
    ['a single-quoted key under [build]', '[build]\n\'rustflags\' = ["-Dwarnings"]\n'],
    ['an inline table', 'build = { rustflags = ["-Dwarnings"] }\n'],
    ['an inline table with a quoted key', 'build = { "rustflags" = ["-Dwarnings"] }\n'],
    ['a dotted key', 'build.rustflags = ["-Dwarnings"]\n'],
    ['a dotted key with spaces', 'build . rustflags = ["-Dwarnings"]\n'],
    ['a dotted key with a quoted part', 'build."rustflags" = ["-Dwarnings"]\n'],
    ['a target table', '[target.x86_64-unknown-linux-gnu]\nrustflags = ["-Cx"]\n'],
    ['a quoted target table', '[target."cfg(unix)"]\nrustflags = ["-Cx"]\n'],
    ['a multi-line array', '[build]\nrustflags = [\n  "-Dwarnings",\n]\n'],
    ['a table header with spaces', '[ build ]\n  rustflags   =   "-Dwarnings"\n'],
    ['Windows line endings', '[build]\r\nrustflags = ["-Dwarnings"]\r\n'],
    ['another letter case', '[build]\nRustFlags = ["-Dwarnings"]\n'],
    ['a key after a trailing comment line', '# note\n[build]\n#\nrustflags = ["-Dwarnings"]\n'],
    ['a trailing comment (conservative)', 'retry = 3 # rustflags\n'],
  ])('refuses %s', (_label, text) => {
    expect(detect({ [CONFIG]: text })).toHaveLength(1);
  });

  it('refuses a key spelled with TOML escape sequences', () => {
    for (const text of [
      '[build]\n"rust\\u0066lags" = ["-Dwarnings"]\n',
      '[build]\n"\\u0072ustflags" = ["-Dwarnings"]\n',
      '[build]\n"rustf\\U0000006cags" = ["-Dwarnings"]\n',
      '[build]\n"rust\\x66lags" = ["-Dwarnings"]\n',
    ]) {
      expect(detect({ [CONFIG]: text }), text).toEqual([
        `the Cargo configuration file ${CONFIG} (it contains a TOML escape sequence that could spell rustflags)`,
      ]);
    }
  });

  it('refuses a configuration file that includes other files, which are not followed', () => {
    for (const text of [
      'include = ["extra.toml"]\n',
      '"include" = "extra.toml"\n',
      "'include' = ['extra.toml']\n",
      '[net]\nretry = 1\n  include = [{ path = "x.toml" }]\n',
    ]) {
      expect(detect({ [CONFIG]: text }), text).toEqual([
        `the Cargo configuration file ${CONFIG} (it includes other configuration files, which are not inspected)`,
      ]);
    }
  });

  it('refuses a configuration file that exists but cannot be read, or inspected', () => {
    expect(detect({ [CONFIG]: new Error('EACCES') })).toEqual([
      `the Cargo configuration file ${CONFIG} (it could not be read)`,
    ]);
    expect(
      detect({}, {}, (file) => {
        if (file === CONFIG) {
          throw new Error('EIO');
        }
        return false;
      }),
    ).toEqual([`the Cargo configuration file ${CONFIG} (it could not be read)`]);
  });

  it('accepts files that cannot set rustflags: other keys, full-line comments, missing files', () => {
    expect(
      detect({
        '/home/dev/.cargo/config.toml': [
          '[net]',
          'retry = 3',
          '# rustflags = ["-C", "x"]',
          '   #   build.rustflags = ["-Dwarnings"]',
          '[http]',
          'timeout = 30',
          '[alias]',
          'b = "build --release"',
          '[env]',
          'GREETING = "hello"',
          '',
        ].join('\n'),
      }),
    ).toEqual([]);
    expect(detect({})).toEqual([]);
  });

  it('finds rustflags set through Cargo environment variables, in any letter case', () => {
    expect(detect({}, { CARGO_BUILD_RUSTFLAGS: '-Dwarnings' })).toEqual([
      'the environment variable CARGO_BUILD_RUSTFLAGS',
    ]);
    expect(detect({}, { cargo_build_rustflags: '-Dwarnings' })).toHaveLength(1);
    expect(detect({}, { CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS: '-Cx' })).toEqual([
      'the environment variable CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS',
    ]);
  });

  it('searches every ancestor and CARGO_HOME with Windows paths too', () => {
    const files: Record<string, string> = {
      'C:\\Users\\dev\\.cargo\\config.toml': 'build.rustflags = ["-Dwarnings"]\n',
    };
    const found = remap.configuredRustflags({
      root: 'C:\\Users\\dev\\src\\solqrypt',
      env: {},
      cargoHome: 'D:\\cargo',
      pathApi: path.win32,
      exists: (file) => file in files,
      readText: (file) => files[file] ?? '',
    });
    expect(found).toEqual([
      'the Cargo configuration file C:\\Users\\dev\\.cargo\\config.toml (it mentions rustflags)',
    ]);
    files['D:\\cargo\\config.toml'] = '[build]\n"rustflags" = []\n';
    expect(
      remap.configuredRustflags({
        root: 'C:\\Users\\dev\\src\\solqrypt',
        env: {},
        cargoHome: 'D:\\cargo',
        pathApi: path.win32,
        exists: (file) => file in files,
        readText: (file) => files[file] ?? '',
      }),
    ).toHaveLength(2);
  });
});

// Part 2: the real scripts against stub programs.
const STUB_CARGO = `#!/bin/sh
case "$1" in
  metadata)
    printf '{"target_directory":"%s"}' "$STUB_TARGET"
    exit 0
    ;;
  build)
    {
      printf 'CWD=%s\\n' "$(pwd)"
      printf 'ARGS=%s\\n' "$*"
      printf 'ENCODED=%s\\n' "$(printf '%s' "$CARGO_ENCODED_RUSTFLAGS" | tr '\\037' '|')"
      printf 'RUSTFLAGS=%s\\n' "\${RUSTFLAGS-<unset>}"
      printf 'HOME_RESOLVED=%s\\n' "$(cd "$CARGO_HOME" 2>/dev/null && pwd -P)"
    } >> "$STUB_LOG"
    mkdir -p "$STUB_TARGET/release" "$STUB_TARGET/debug" "$STUB_TARGET/wasm32-unknown-unknown/release"
    # Synthetic addons: an ELF x86-64 header prefix and a marker (see helpers/native-build-stub.ts).
    for name in libsolqrypt_node.so libsolqrypt_node.dylib solqrypt_node.dll; do
      printf '${STUB_ELF_PRINTF}STUB' > "$STUB_TARGET/release/$name"
      printf '${STUB_ELF_PRINTF}STUB' > "$STUB_TARGET/debug/$name"
    done
    : > "$STUB_TARGET/wasm32-unknown-unknown/release/solqrypt_wasm.wasm"
    exit 0
    ;;
esac
exit 1
`;
const STUB_BINDGEN = `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "wasm-bindgen 0.2.130"
  exit 0
fi
printf 'BINDGEN=%s\\n' "$*" >> "$STUB_LOG"
exit 0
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

describe.skipIf(process.platform === 'win32')('the build scripts, run against stub cargo', () => {
  let workspace = '';
  let fakeRoot = '';
  let log = '';
  let target = '';
  let home = '';

  beforeAll(() => {
    workspace = realpathSync(mkdtempSync(join(tmpdir(), 'solqrypt-remap-')));
    fakeRoot = join(workspace, 'repo');
    prepareFakeRepository(fakeRoot, SCRIPTS, ['build-wasm.mjs']);
    mkdirSync(join(fakeRoot, 'packages', 'wasm'), { recursive: true });
    copyFileSync(
      join(ROOT, 'packages', 'wasm', 'Cargo.toml'),
      join(fakeRoot, 'packages', 'wasm', 'Cargo.toml'),
    );
    mkdirSync(join(workspace, 'bin'));
    writeFileSync(join(workspace, 'bin', 'cargo'), STUB_CARGO);
    writeFileSync(join(workspace, 'bin', 'wasm-bindgen'), STUB_BINDGEN);
    writeFileSync(join(workspace, 'bin', 'strip'), STUB_STRIP);
    chmodSync(join(workspace, 'bin', 'strip'), 0o755);
    chmodSync(join(workspace, 'bin', 'cargo'), 0o755);
    chmodSync(join(workspace, 'bin', 'wasm-bindgen'), 0o755);
    target = join(workspace, 'target');
    log = join(workspace, 'calls.log');
    home = join(workspace, 'cargo-home');
    mkdirSync(home);
  });

  afterAll(() => {
    rmSync(workspace, { recursive: true, force: true });
  });

  function run(script: string, extra: Env = {}, args: string[] = []) {
    writeFileSync(log, '');
    // Only what the scripts need, so that the machine's own Rust variables cannot leak in.
    const env: Env = {
      PATH: `${join(workspace, 'bin')}${path.delimiter}${process.env['PATH'] ?? ''}`,
      HOME: workspace,
      CARGO_HOME: home,
      STUB_TARGET: target,
      STUB_LOG: log,
      ...extra,
    };
    const result = spawnSync(process.execPath, [join(fakeRoot, 'scripts', script), ...args], {
      cwd: workspace,
      env: env,
      encoding: 'utf8',
    });
    const lines = readFileSync(log, 'utf8').split('\n');
    const field = (name: string): string | undefined =>
      lines.find((line) => line.startsWith(`${name}=`))?.slice(name.length + 1);
    return { result, field, calls: lines.filter((line) => line.startsWith('ARGS=')).length };
  }

  const expectedFlags = (): string[] => [
    `--remap-path-prefix=${fakeRoot}=/build/solqrypt`,
    `--remap-path-prefix=${join(home, 'registry', 'src')}=/cargo/registry/src`,
  ];

  it('build-node-addon passes the remapping and keeps its cargo arguments and directory', () => {
    const { result, field } = run('build-node-addon.mjs');
    expect(result.status, result.stderr).toBe(0);
    expect(field('ARGS')).toBe('build -p solqrypt-node --locked --release');
    expect(field('CWD')).toBe(fakeRoot);
    expect(field('ENCODED')?.split('|')).toEqual(expectedFlags());
  });

  it('build-wasm passes the remapping and keeps target, profile and locking', () => {
    const { result, field } = run('build-wasm.mjs');
    expect(result.status, result.stderr).toBe(0);
    expect(field('ARGS')).toBe(
      'build -p solqrypt-wasm --locked --target wasm32-unknown-unknown --release',
    );
    expect(field('CWD')).toBe(fakeRoot);
    expect(field('ENCODED')?.split('|')).toEqual(expectedFlags());
    expect(field('BINDGEN')).toContain('--target web');
  });

  it('keeps the debug profile option', () => {
    const { result, field } = run('build-node-addon.mjs', {}, ['--debug']);
    expect(result.status, result.stderr).toBe(0);
    expect(field('ARGS')).toBe('build -p solqrypt-node --locked');
    expect(field('ENCODED')?.split('|')).toEqual(expectedFlags());
  });

  it.each(['build-node-addon.mjs', 'build-wasm.mjs'])(
    '%s resolves a relative CARGO_HOME against the repository root, not the starting directory',
    (script) => {
      const relative = 'relative-cargo-home';
      mkdirSync(join(fakeRoot, relative), { recursive: true });
      try {
        // The process starts in `workspace`, one level above the repository root.
        const { result, field } = run(script, { CARGO_HOME: relative });
        expect(result.status, result.stderr).toBe(0);
        // What cargo itself resolves the variable to (it runs in the repository root).
        expect(field('HOME_RESOLVED')).toBe(join(fakeRoot, relative));
        expect(field('ENCODED')?.split('|')).toEqual([
          `--remap-path-prefix=${fakeRoot}=/build/solqrypt`,
          `--remap-path-prefix=${join(fakeRoot, relative, 'registry', 'src')}=/cargo/registry/src`,
        ]);
      } finally {
        rmSync(join(fakeRoot, relative), { recursive: true, force: true });
      }
    },
  );

  it.each(['build-node-addon.mjs', 'build-wasm.mjs'])(
    '%s keeps RUSTFLAGS given by the caller',
    (script) => {
      const { result, field } = run(script, { RUSTFLAGS: '-C target-cpu=x86-64 --cfg demo' });
      expect(result.status, result.stderr).toBe(0);
      expect(field('ENCODED')?.split('|')).toEqual([
        ...expectedFlags(),
        '-C',
        'target-cpu=x86-64',
        '--cfg',
        'demo',
      ]);
    },
  );

  it.each(['build-node-addon.mjs', 'build-wasm.mjs'])(
    '%s keeps CARGO_ENCODED_RUSTFLAGS given by the caller',
    (script) => {
      const { result, field } = run(script, {
        CARGO_ENCODED_RUSTFLAGS: ['--cfg', 'has space'].join(SEPARATOR),
      });
      expect(result.status, result.stderr).toBe(0);
      expect(field('ENCODED')?.split('|')).toEqual([...expectedFlags(), '--cfg', 'has space']);
    },
  );

  it.each([
    ['build-node-addon.mjs', '[build]\nrustflags = ["-Dwarnings"]\n'],
    ['build-wasm.mjs', '[build]\nrustflags = ["-Dwarnings"]\n'],
    ['build-node-addon.mjs', '[build]\n"rustflags" = ["-Dwarnings"]\n'],
    ['build-wasm.mjs', 'build = { rustflags = ["-Dwarnings"] }\n'],
    ['build-node-addon.mjs', 'build . rustflags = ["-Dwarnings"]\n'],
  ])('%s refuses to run cargo when a Cargo config file would be hidden (%j)', (script, text) => {
    mkdirSync(join(fakeRoot, '.cargo'), { recursive: true });
    writeFileSync(join(fakeRoot, '.cargo', 'config.toml'), text);
    try {
      const { result, calls } = run(script);
      expect(result.status).not.toBe(0);
      expect(result.stderr).toMatch(/rustflags.*silently ignored.*RUSTFLAGS/s);
      expect(calls).toBe(0);
    } finally {
      rmSync(join(fakeRoot, '.cargo'), { recursive: true, force: true });
    }
  });

  it('does not refuse when RUSTFLAGS is given: Cargo would ignore the config file anyway', () => {
    mkdirSync(join(fakeRoot, '.cargo'), { recursive: true });
    writeFileSync(join(fakeRoot, '.cargo', 'config.toml'), '[build]\n"rustflags" = []\n');
    try {
      const { result, field } = run('build-node-addon.mjs', { RUSTFLAGS: '--cfg demo' });
      expect(result.status, result.stderr).toBe(0);
      expect(field('ENCODED')?.split('|')).toEqual([...expectedFlags(), '--cfg', 'demo']);
    } finally {
      rmSync(join(fakeRoot, '.cargo'), { recursive: true, force: true });
    }
  });
});
