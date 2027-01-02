/**
 * Tests of the package as it would be installed: the published declaration graph, the
 * list of packed files and a Node.js run against the packed layout.
 *
 * The package is assembled in a temporary directory: the TypeScript sources are compiled
 * with the build configuration into `dist`, the rest is copied from the package
 * directory, and `npm pack --dry-run` decides which files the manifest selects. The
 * files it selects are then copied into `node_modules/@solqrypt/sdk` of a temporary
 * consumer project. Nothing is written to the repository.
 *
 * These tests need the generated WebAssembly files (`npm run build:wasm`). A missing
 * build is a failure, not a skip.
 *
 * Since milestone M4.2.1b phase 2 the package carries `native-integrity.json`. The assembled copy
 * gets a SYNTHETIC release manifest, generated with scripts/native-manifest.mjs from two small
 * fixture files that only have the ELF and PE signatures (they are not addons). It replaces any
 * local manifest of the working copy in the assembled copy only, so these tests neither need a
 * native build nor change the repository.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, posix } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { REQUIRED_MODULE_FUNCTIONS } from '../src/runtime-module.js';

const SDK_DIRECTORY = fileURLToPath(new URL('../', import.meta.url));
const ROOT_DIRECTORY = fileURLToPath(new URL('../../../', import.meta.url));
const TSC = createRequire(import.meta.url).resolve('typescript/lib/tsc.js');
const SETUP_TIMEOUT_MS = 180_000;

interface Manifest {
  readonly name: string;
  readonly private?: boolean;
  readonly license?: string;
  readonly type?: string;
  readonly files: readonly string[];
  readonly exports: Record<string, string | Record<string, string>>;
  readonly scripts?: Record<string, string>;
  readonly optionalDependencies?: unknown;
  readonly bin?: unknown;
}

interface PackedFile {
  readonly path: string;
  readonly size: number;
}

let workspace = '';
let stage = '';
let installed = '';
let packedFiles: readonly PackedFile[] = [];
let fixtures = '';
let releaseManifestText = '';
let localManifestText = '';

const MANIFEST_SCRIPT = join(ROOT_DIRECTORY, 'scripts', 'native-manifest.mjs');
const CHECK_SCRIPT = join(ROOT_DIRECTORY, 'scripts', 'check-package-artifacts.mjs');

/** Generates a manifest from the synthetic fixtures with the phase 1 generator. */
function generateManifest(channel: 'release' | 'local'): string {
  const targets =
    channel === 'release'
      ? [
          `linux-x64-gnu=${join(fixtures, 'linux.node')}`,
          `win32-x64-msvc=${join(fixtures, 'win.node')}`,
        ]
      : [`linux-x64-gnu=${join(fixtures, 'linux.node')}`];
  return execFileSync(
    process.execPath,
    [
      MANIFEST_SCRIPT,
      'generate',
      '--channel',
      channel,
      ...targets.flatMap((target) => ['--target', target]),
    ],
    { encoding: 'utf8' },
  );
}

/** Runs the prepack check on a copy of the installed package with the given manifest text. */
function checkWithManifest(
  name: string,
  manifest: string | undefined,
  mode: readonly string[] = [],
): { status: number | null; stderr: string } {
  const copy = join(workspace, 'checks', name);
  cpSync(installed, copy, { recursive: true });
  rmSync(join(copy, 'native-integrity.json'), { force: true });
  if (manifest !== undefined) {
    writeFileSync(join(copy, 'native-integrity.json'), manifest);
  }
  const result = spawnSync(process.execPath, [CHECK_SCRIPT, ...mode, copy], { encoding: 'utf8' });
  return { status: result.status, stderr: result.stderr };
}

function run(command: string, args: readonly string[], cwd: string): string {
  return execFileSync(command, [...args], { cwd, encoding: 'utf8', stdio: 'pipe' });
}

/**
 * Locates npm's JavaScript entry point. Spawning the `npm` command directly fails on Windows,
 * where it is a `.cmd` shim that cannot be executed without a shell, so npm is run as
 * `node <npm-cli.js>` instead. Throws an actionable error when the path is not configured; the
 * package tests are never skipped silently.
 */
export function resolveNpmCli(environment: NodeJS.ProcessEnv): string {
  const configured = environment['npm_execpath'];
  if (configured === undefined || configured === '') {
    throw new Error(
      'Cannot locate the npm CLI: the npm_execpath environment variable is not set. ' +
        'Run the tests through npm (for example `npm test`) or set npm_execpath to the absolute ' +
        'path of npm-cli.js (for example <node prefix>/node_modules/npm/bin/npm-cli.js).',
    );
  }
  if (!existsSync(configured)) {
    throw new Error(
      `Cannot locate the npm CLI: npm_execpath points to "${configured}", which does not exist. ` +
        'Set npm_execpath to the absolute path of an existing npm-cli.js.',
    );
  }
  return configured;
}

function runNpm(args: readonly string[], cwd: string): string {
  return run(process.execPath, [resolveNpmCli(process.env), ...args], cwd);
}

function readManifest(directory: string): Manifest {
  return JSON.parse(readFileSync(join(directory, 'package.json'), 'utf8')) as Manifest;
}

/** Type-checks a consumer project and returns the compiler output and exit status. */
function typeCheck(project: string): { status: number | null; output: string } {
  const result = spawnSync(process.execPath, [TSC, '-p', join(project, 'tsconfig.json')], {
    cwd: project,
    encoding: 'utf8',
  });
  return { status: result.status, output: `${result.stdout}${result.stderr}` };
}

/** Writes a consumer project. By default it uses only ES2023: no DOM, no Node.js types. */
function writeConsumer(name: string, source: string, lib: readonly string[] = ['ES2023']): string {
  const project = join(workspace, name);
  mkdirSync(project, { recursive: true });
  writeFileSync(
    join(project, 'tsconfig.json'),
    JSON.stringify({
      compilerOptions: {
        target: 'ES2023',
        lib,
        types: [],
        module: 'NodeNext',
        moduleResolution: 'NodeNext',
        strict: true,
        skipLibCheck: false,
        noEmit: true,
      },
      include: ['index.ts'],
    }),
  );
  writeFileSync(join(project, 'index.ts'), source);
  mkdirSync(join(project, 'node_modules', '@solqrypt'), { recursive: true });
  cpSync(installed, join(project, 'node_modules', '@solqrypt', 'sdk'), { recursive: true });
  return project;
}

/** Follows the relative imports of a compiled module and returns every file reached. */
function importClosure(directory: string, entry: string): Map<string, string> {
  const reached = new Map<string, string>();
  const pending = [entry];
  while (pending.length > 0) {
    const file = pending.pop();
    if (file === undefined || reached.has(file)) {
      continue;
    }
    const code = readFileSync(join(directory, file), 'utf8');
    reached.set(file, code);
    for (const match of code.matchAll(/(?:from|import)\s*['"](\.[^'"]+)['"]/g)) {
      const specifier = match[1];
      if (specifier !== undefined) {
        pending.push(posix.normalize(posix.join(posix.dirname(file), specifier)));
      }
    }
  }
  return reached;
}

beforeAll(() => {
  if (
    !existsSync(join(SDK_DIRECTORY, 'wasm', 'solqrypt_wasm.js')) ||
    !existsSync(join(SDK_DIRECTORY, 'wasm', 'solqrypt_wasm_bg.wasm'))
  ) {
    throw new Error(
      'The WebAssembly module is not built. Run `npm run build:wasm` first. ' +
        'These tests do not skip: a missing module is a failure, not a pass.',
    );
  }

  workspace = mkdtempSync(join(tmpdir(), 'solqrypt-package-'));

  // 1. Compile with the build configuration into a temporary directory.
  const compiled = join(workspace, 'compiled', 'dist');
  run(process.execPath, [TSC, '-p', 'tsconfig.build.json', '--outDir', compiled], SDK_DIRECTORY);

  // 2. Assemble the package directory: everything that is in the directory now, with
  //    the freshly compiled `dist`.
  stage = join(workspace, 'stage');
  cpSync(SDK_DIRECTORY, stage, {
    recursive: true,
    filter: (source) => !/[\\/](node_modules|dist|\.browser-build)$/.test(source),
  });
  cpSync(compiled, join(stage, 'dist'), { recursive: true });

  // 2b. A synthetic release manifest for the assembled copy (see the header).
  fixtures = join(workspace, 'fixtures');
  mkdirSync(fixtures);
  writeFileSync(join(fixtures, 'linux.node'), Buffer.from('\x7fELF synthetic fixture', 'latin1'));
  writeFileSync(join(fixtures, 'win.node'), Buffer.from('MZ synthetic fixture', 'latin1'));
  releaseManifestText = generateManifest('release');
  localManifestText = generateManifest('local');
  writeFileSync(join(stage, 'native-integrity.json'), releaseManifestText);

  // 3. Let npm decide which files the manifest selects.
  const report = JSON.parse(runNpm(['pack', '--dry-run', '--json', '--ignore-scripts'], stage)) as {
    files: PackedFile[];
  }[];
  packedFiles = report[0]?.files ?? [];

  // 4. "Install" the selected files.
  installed = join(workspace, 'installed');
  for (const file of packedFiles) {
    const destination = join(installed, file.path);
    mkdirSync(dirname(destination), { recursive: true });
    cpSync(join(stage, file.path), destination);
  }
}, SETUP_TIMEOUT_MS);

afterAll(() => {
  if (workspace !== '') {
    rmSync(workspace, { recursive: true, force: true });
  }
});

describe('npm CLI resolution', () => {
  it('uses npm_execpath when it points to an existing file', () => {
    expect(resolveNpmCli({ npm_execpath: fileURLToPath(import.meta.url) })).toBe(
      fileURLToPath(import.meta.url),
    );
  });

  it('fails with an actionable error when npm_execpath is not set', () => {
    expect(() => resolveNpmCli({})).toThrow(/npm_execpath environment variable is not set/);
    expect(() => resolveNpmCli({ npm_execpath: '' })).toThrow(/npm_execpath/);
    expect(() => resolveNpmCli({})).toThrow(/npm test/);
  });

  it('fails with an actionable error when npm_execpath does not exist', () => {
    expect(() =>
      resolveNpmCli({ npm_execpath: join(tmpdir(), 'no-such-dir', 'npm-cli.js') }),
    ).toThrow(/does not exist/);
  });
});

describe('package manifest', () => {
  it('declares the public preview policy and keeps the SDK ESM-only', () => {
    const manifest = readManifest(SDK_DIRECTORY);
    expect(manifest.private).toBe(false);
    expect(manifest).toHaveProperty('version', '0.1.0-preview.2');
    expect(manifest).toHaveProperty('publishConfig', {
      access: 'public',
      tag: 'preview',
    });
    expect(manifest.type).toBe('module');
    expect(manifest.optionalDependencies).toBeUndefined();
    expect(manifest.bin).toBeUndefined();
    const scripts = Object.keys(manifest.scripts ?? {});
    expect(scripts.filter((name) => /^(pre|post)?install$/.test(name))).toEqual([]);
  });

  it('exposes Node.js code only under the node condition', () => {
    const { exports } = readManifest(SDK_DIRECTORY);
    expect(exports['./node']).toEqual({ types: './dist/node.d.ts', node: './dist/node.js' });
    for (const [subpath, target] of Object.entries(exports)) {
      if (subpath === './node' || typeof target === 'string') {
        continue;
      }
      expect(Object.keys(target), subpath).not.toContain('node');
    }
  });

  it('has no CommonJS condition', () => {
    const text = JSON.stringify(readManifest(SDK_DIRECTORY).exports);
    expect(text).not.toContain('"require"');
  });
});

describe('packed files', () => {
  it('contains the compiled TypeScript, the declarations and the WebAssembly files', () => {
    const paths = packedFiles.map((file) => file.path);
    for (const required of [
      'package.json',
      'LICENSE',
      'README.md',
      'dist/index.js',
      'dist/index.d.ts',
      'dist/node.js',
      'dist/node.d.ts',
      'dist/wasm.js',
      'dist/wasm.d.ts',
      'types/wasm-glue.d.ts',
      'wasm/solqrypt_wasm.js',
      'wasm/solqrypt_wasm_bg.wasm',
      'native-integrity.json',
    ]) {
      expect(paths, required).toContain(required);
    }
  });

  it('contains the native integrity manifest of the assembled package, byte for byte', () => {
    expect(readFileSync(join(installed, 'native-integrity.json'), 'utf8')).toBe(
      releaseManifestText,
    );
  });

  it('contains the repository MIT license and a README that states the status', () => {
    const license = readFileSync(join(installed, 'LICENSE'), 'utf8');
    expect(license).toBe(readFileSync(join(ROOT_DIRECTORY, 'LICENSE'), 'utf8'));
    expect(license.startsWith('MIT License')).toBe(true);
    const manifest = readManifest(installed);
    expect(manifest.license).toBe('MIT');
    const readme = readFileSync(join(installed, 'README.md'), 'utf8')
      .replace(/\s+/g, ' ')
      .replace(/> /g, '');
    expect(readme).toContain('Private Preview 2 preparation');
    expect(readme).toContain('not been independently security-audited');
    expect(readme).toContain('not FIPS validated or certified');
    expect(readme).toContain('**not** currently protect Solana wallets');
  });

  it('contains a WebAssembly module and not an empty placeholder', () => {
    const bytes = readFileSync(join(installed, 'wasm', 'solqrypt_wasm_bg.wasm'));
    expect(bytes.length).toBeGreaterThan(100_000);
    expect([...bytes.subarray(0, 4)]).toEqual([0x00, 0x61, 0x73, 0x6d]);
  });

  it('contains nothing outside the allowed layout', () => {
    const allowed =
      /^(package\.json|README(\.md)?|LICENSE(\.md)?|native-integrity\.json|dist\/.+|src\/.+\.ts|types\/wasm-glue\.d\.ts|wasm\/solqrypt_wasm\.js|wasm\/solqrypt_wasm_bg\.wasm)$/;
    const unexpected = packedFiles.map((file) => file.path).filter((path) => !allowed.test(path));
    expect(unexpected).toEqual([]);
  });

  it('leaves out tests, fixtures, keys, native binaries and build intermediates', () => {
    for (const { path } of packedFiles) {
      expect(path, path).not.toMatch(/^(test|test-browser|native|\.browser-build)\//);
      expect(path, path).not.toMatch(/\.(node|pem|key|hex|sqk|tsbuildinfo)$/);
      expect(path, path).not.toMatch(/fixtures|tsconfig|vitest\.config/);
      expect(path, path).not.toMatch(/^wasm\/.*\.d\.ts$/);
    }
  });

  it('is rejected by the prepack check when the generated files are missing', () => {
    const script = CHECK_SCRIPT;

    const complete = spawnSync(process.execPath, [script, installed], { encoding: 'utf8' });
    expect(complete.status, complete.stderr).toBe(0);

    const empty = join(workspace, 'empty-package');
    mkdirSync(empty, { recursive: true });
    const missing = spawnSync(process.execPath, [script, empty], { encoding: 'utf8' });
    expect(missing.status).toBe(1);
    expect(missing.stderr).toContain('wasm/solqrypt_wasm_bg.wasm');
    expect(missing.stderr).toContain('npm run build:wasm');
  });
});

describe('native integrity manifest in release packaging (phase 2)', () => {
  it('the release check accepts the release manifest of the assembled package', () => {
    const result = checkWithManifest('release', releaseManifestText);
    expect(result.status, result.stderr).toBe(0);
  });

  it.each<[string, () => string | undefined, string]>([
    ['a missing manifest', () => undefined, 'missing: native-integrity.json'],
    ['a local manifest', () => localManifestText, 'channel is local, but release is required'],
    [
      'a manifest for another SDK version',
      () => releaseManifestText.replace(/"sdkVersion": "[^"]+"/, '"sdkVersion": "9.9.9"'),
      'not for',
    ],
    ['a non-canonical manifest', () => releaseManifestText.replace('{\n', '{ \n'), 'canonical'],
    ['an invalid manifest', () => '{', 'not valid JSON'],
    [
      'an incomplete release target set',
      () => {
        const value = JSON.parse(releaseManifestText) as { targets: unknown[] };
        value.targets = value.targets.slice(1);
        return `${JSON.stringify(value, null, 2)}\n`;
      },
      'every supported target',
    ],
  ])('the release check refuses %s', (name, manifest, expected) => {
    const result = checkWithManifest(`refuse-${name.replaceAll(' ', '-')}`, manifest());
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(expected);
  });

  it('the private test mode accepts a local manifest and refuses a release manifest', () => {
    const local = checkWithManifest('private-local', localManifestText, ['--private-test-local']);
    expect(local.status, local.stderr).toBe(0);
    const release = checkWithManifest('private-release', releaseManifestText, [
      '--private-test-local',
    ]);
    expect(release.status).toBe(1);
    expect(release.stderr).toContain('channel is release, but local is required');
  });

  it('the SDK runs the release check as prepack, with no option that selects the test mode', () => {
    const manifest = readManifest(SDK_DIRECTORY);
    expect(manifest.scripts?.['prepack']).toBe('node ../../scripts/check-package-artifacts.mjs');
    expect(manifest.files).toContain('native-integrity.json');
  });
});

describe('declaration graph', () => {
  const consumer = `
import { ALGORITHMS, SolQryptError } from '@solqrypt/sdk';
import type { Backend, AlgorithmName } from '@solqrypt/sdk';
import { loadNodeBackend } from '@solqrypt/sdk/node';
import { loadWasmBackend } from '@solqrypt/sdk/wasm';
import type { WasmBackendOptions, WasmGlue, WasmSource } from '@solqrypt/sdk/wasm';
import * as glue from '@solqrypt/sdk/wasm/glue';

const names: AlgorithmName[] = Object.keys(ALGORITHMS) as AlgorithmName[];
const options: WasmBackendOptions = { glue, wasm: new Uint8Array(0) };
const glueFromNamespace: WasmGlue = glue;
const source: WasmSource = { href: 'https://example.invalid/solqrypt.wasm' };

export async function load(): Promise<[Backend, Backend, number, WasmGlue, WasmSource]> {
  const wasm = await loadWasmBackend(options);
  const native = await loadNodeBackend({ addonPath: 'solqrypt.node' });
  if (names.length === 0) {
    throw new SolQryptError('BACKEND', 'empty registry');
  }
  return [wasm, native, names.length, glueFromNamespace, source];
}
`;

  it('compiles with no DOM library, no Node.js types and skipLibCheck disabled', () => {
    const { status, output } = typeCheck(writeConsumer('consumer-ok', consumer));
    expect(output).toBe('');
    expect(status).toBe(0);
  });

  it('is checked by a compiler configuration that really has no DOM library', () => {
    const control = `export const module: WebAssembly.Module | undefined = undefined;\n`;
    const { status, output } = typeCheck(writeConsumer('consumer-control', control));
    expect(status).not.toBe(0);
    expect(output).toContain("Cannot find namespace 'WebAssembly'");
  });

  const typedLoad = `
import { loadWasmBackend } from '@solqrypt/sdk/wasm';
import type { WasmCompiledModule, WasmResponseLike } from '@solqrypt/sdk/wasm';
import * as glue from '@solqrypt/sdk/wasm/glue';

declare const compiled: WasmCompiledModule;
declare const response: WasmResponseLike;
declare const buffer: ArrayBuffer;
declare const view: DataView;

export const accepted = [
  loadWasmBackend({ glue, wasm: compiled }),
  loadWasmBackend({ glue, wasm: buffer }),
  loadWasmBackend({ glue, wasm: view }),
  loadWasmBackend({ glue, wasm: new Uint8Array(4) }),
  loadWasmBackend({ glue, wasm: 'https://example.invalid/solqrypt.wasm' }),
  loadWasmBackend({ glue, wasm: { href: 'https://example.invalid/solqrypt.wasm' } }),
  loadWasmBackend({ glue, wasm: { url: 'https://example.invalid/solqrypt.wasm' } }),
  loadWasmBackend({ glue, wasm: response }),
  loadWasmBackend({ glue, wasm: Promise.resolve(response) }),
];
`;

  it('accepts the documented WebAssembly sources without the DOM library', () => {
    const { status, output } = typeCheck(writeConsumer('consumer-sources', typedLoad));
    expect(output).toBe('');
    expect(status).toBe(0);
  });

  it('accepts real DOM objects and a WebAssembly.Module when the DOM library is present', () => {
    const domSources = `
import { loadWasmBackend } from '@solqrypt/sdk/wasm';
import * as glue from '@solqrypt/sdk/wasm/glue';

declare const module: WebAssembly.Module;

export const accepted = [
  loadWasmBackend({ glue, wasm: module }),
  loadWasmBackend({ glue, wasm: new URL('https://example.invalid/solqrypt.wasm') }),
  loadWasmBackend({ glue, wasm: new Request('https://example.invalid/solqrypt.wasm') }),
  loadWasmBackend({ glue, wasm: fetch('https://example.invalid/solqrypt.wasm') }),
];
`;
    const project = writeConsumer('consumer-dom', domSources, ['ES2023', 'DOM']);
    const { status, output } = typeCheck(project);
    expect(output).toBe('');
    expect(status).toBe(0);
  });

  it('rejects values that are not a WebAssembly source', () => {
    const rejected = `
import { loadWasmBackend } from '@solqrypt/sdk/wasm';
import * as glue from '@solqrypt/sdk/wasm/glue';

const notAModule = { foo: 1 };
export const attempts = [
  loadWasmBackend({ glue, wasm: notAModule }),
  loadWasmBackend({ glue, wasm: 42 }),
  loadWasmBackend({ glue, wasm: true }),
  loadWasmBackend({ glue, wasm: () => undefined }),
  loadWasmBackend({ glue: {}, wasm: new Uint8Array(0) }),
  loadWasmBackend({ wasm: new Uint8Array(0) }),
];
`;
    const { status, output } = typeCheck(writeConsumer('consumer-rejected', rejected));
    expect(status).not.toBe(0);
    const lines = output.split('\n').filter((line) => line.includes('error TS'));
    // One diagnostic for each of the six attempts, none of them about a missing library.
    expect(lines).toHaveLength(6);
    expect(lines.join('\n')).not.toMatch(/Cannot find (name|namespace|global type)/);
    for (const line of lines) {
      expect(line).toMatch(/error TS(2322|2345|2353|2739|2740|2741)/);
    }
  });

  it('declares every function that the loader requires from the glue module', () => {
    const declarations = readFileSync(join(installed, 'types', 'wasm-glue.d.ts'), 'utf8');
    for (const name of [...REQUIRED_MODULE_FUNCTIONS, 'initSync', 'wasmVersion']) {
      expect(declarations, name).toMatch(new RegExp(`export declare const ${name}:`));
    }
    expect(declarations).toContain('export default initialise;');
  });

  it('describes the names that the generated glue module actually exports', async () => {
    const glueUrl = new URL('../wasm/solqrypt_wasm.js', import.meta.url).href;
    const exported = Object.keys((await import(/* @vite-ignore */ glueUrl)) as object);
    for (const name of [...REQUIRED_MODULE_FUNCTIONS, 'initSync', 'wasmVersion', 'default']) {
      expect(exported, name).toContain(name);
    }
  });
});

describe('browser-safe import graph', () => {
  it('keeps Node.js built-ins and the Node.js entry out of the root and WebAssembly entries', () => {
    for (const entry of ['index.js', 'wasm.js']) {
      const reached = importClosure(join(installed, 'dist'), entry);
      expect(reached.size, entry).toBeGreaterThan(1);
      expect([...reached.keys()], entry).not.toContain('node.js');
      for (const [file, code] of reached) {
        expect(code, `${entry} -> ${file}`).not.toMatch(/from\s*['"]node:|import\s*\(\s*['"]node:/);
        expect(code, `${entry} -> ${file}`).not.toMatch(/\brequire\s*\(/);
      }
    }
  });

  it('keeps Node.js built-ins out of the generated glue module', () => {
    const glueCode = readFileSync(join(installed, 'wasm', 'solqrypt_wasm.js'), 'utf8');
    expect(glueCode).not.toMatch(/['"]node:/);
    expect(glueCode).not.toMatch(/\brequire\s*\(/);
  });
});

describe('installed package under Node.js', () => {
  it('loads the WebAssembly backend from the packed files and signs with ML-DSA-65', () => {
    const project = join(workspace, 'runtime');
    mkdirSync(join(project, 'node_modules', '@solqrypt'), { recursive: true });
    cpSync(installed, join(project, 'node_modules', '@solqrypt', 'sdk'), { recursive: true });
    writeFileSync(join(project, 'package.json'), JSON.stringify({ type: 'module' }));
    writeFileSync(
      join(project, 'smoke.mjs'),
      `
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { loadWasmBackend } from '@solqrypt/sdk/wasm';
import * as glue from '@solqrypt/sdk/wasm/glue';

const wasm = await readFile(fileURLToPath(import.meta.resolve('@solqrypt/sdk/wasm/module')));
const backend = await loadWasmBackend({ glue, wasm });
const scheme = await backend.signatureScheme('ML-DSA-65');
const pair = await scheme.generateKeyPair();
const message = new TextEncoder().encode('packed layout');
const privateKey = pair.privateKey;
const signature = await scheme.sign(privateKey, message);
await scheme.verify(pair.publicKey, message, signature);
privateKey.destroy();
console.log(backend.runtime);
`,
    );
    const result = spawnSync(process.execPath, ['smoke.mjs'], { cwd: project, encoding: 'utf8' });
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
    expect(result.stdout.trim()).toBe('wasm');
  });
});
