// Builds the WebAssembly module and generates its JavaScript bindings into:
//   sdk/typescript/wasm/solqrypt_wasm.js, solqrypt_wasm_bg.wasm (+ declarations)
//
// Usage: node scripts/build-wasm.mjs [--debug] [--input <module.wasm>]
//
// Standard flow (no flags except --debug):
//   1. cargo build -p solqrypt-wasm --target wasm32-unknown-unknown
//      (needs `rustup target add wasm32-unknown-unknown`)
//   2. wasm-bindgen --target web
//
// The `wasm-bindgen` command line tool must have exactly the version pinned for the
// `wasm-bindgen` crate in packages/wasm/Cargo.toml, otherwise it refuses the module.
// Install it with:  cargo install wasm-bindgen-cli --version =<version> --locked
// Set WASM_BINDGEN to use a binary that is not on PATH.
//
// `--input` skips step 1 and post-processes an existing module. It exists for
// diagnostics only. A module produced by anything other than the standard flow above
// must never be described as a verified build of the standard target.
//
// Step 1 passes `--remap-path-prefix` for the workspace and the Cargo registry (see
// scripts/remap-paths.mjs), keeping any RUSTFLAGS / CARGO_ENCODED_RUSTFLAGS you set. The
// `--input` flow does not build, so it cannot remap anything.
//
// The artifacts are not committed and not published.

import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { remappedCargoEnvironment } from './remap-paths.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const outDirectory = join(root, 'sdk', 'typescript', 'wasm');
const profile = process.argv.includes('--debug') ? 'debug' : 'release';
const inputFlag = process.argv.indexOf('--input');
const inputPath = inputFlag === -1 ? undefined : process.argv[inputFlag + 1];

const manifest = readFileSync(join(root, 'packages', 'wasm', 'Cargo.toml'), 'utf8');
const pinned = /^wasm-bindgen\s*=\s*"=([0-9]+\.[0-9]+\.[0-9]+)"/m.exec(manifest)?.[1];
if (pinned === undefined) {
  throw new Error('Could not read the pinned wasm-bindgen version from packages/wasm/Cargo.toml');
}

const bindgen = process.env.WASM_BINDGEN ?? 'wasm-bindgen';
let installed;
try {
  installed = execFileSync(bindgen, ['--version'], { encoding: 'utf8' }).trim();
} catch {
  throw new Error(
    `Could not run \`${bindgen}\`. Install it with: cargo install wasm-bindgen-cli --version =${pinned} --locked`,
  );
}
if (installed !== `wasm-bindgen ${pinned}`) {
  throw new Error(
    `Version mismatch: found "${installed}" but the crate pins ${pinned}. ` +
      `Install the matching tool: cargo install wasm-bindgen-cli --version =${pinned} --locked`,
  );
}

let wasmFile;
if (inputPath === undefined) {
  const buildArguments = [
    'build',
    '-p',
    'solqrypt-wasm',
    '--locked',
    '--target',
    'wasm32-unknown-unknown',
  ];
  if (profile === 'release') {
    buildArguments.push('--release');
  }
  // Absolute source paths (the Cargo registry, the workspace) are remapped to stable prefixes
  // so that they are not embedded in the module. See scripts/remap-paths.mjs. A configuration
  // problem is reported as such, before cargo runs.
  const buildEnvironment = remappedCargoEnvironment({ root });
  try {
    execFileSync('cargo', buildArguments, { cwd: root, stdio: 'inherit', env: buildEnvironment });
  } catch (error) {
    console.error(
      'The cargo build failed. If the target is missing, run: rustup target add wasm32-unknown-unknown',
    );
    throw error;
  }

  const metadata = JSON.parse(
    execFileSync('cargo', ['metadata', '--format-version', '1', '--no-deps', '--locked'], {
      cwd: root,
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    }),
  );
  wasmFile = join(
    metadata.target_directory,
    'wasm32-unknown-unknown',
    profile,
    'solqrypt_wasm.wasm',
  );
} else {
  wasmFile = resolve(inputPath);
  console.warn(`NOTICE: post-processing an externally built module: ${wasmFile}`);
}

mkdirSync(outDirectory, { recursive: true });
execFileSync(
  bindgen,
  ['--target', 'web', '--out-dir', outDirectory, '--out-name', 'solqrypt_wasm', wasmFile],
  { stdio: 'inherit' },
);
console.log(`WebAssembly bindings written to ${outDirectory}`);
