#!/usr/bin/env node
// Fails unless the files that a packed `@solqrypt/sdk` needs have been generated and, since
// milestone M4.2.1b phase 2, unless the SDK carries a usable native integrity manifest:
//
//   sdk/typescript/dist/                  npm run build
//   sdk/typescript/wasm/                  npm run build:wasm
//   sdk/typescript/native-integrity.json  release: generated from the release artifacts
//                                         local:   written by npm run build:node
//
// Usage:
//   node scripts/check-package-artifacts.mjs [<package directory>]
//       Release packaging. It runs as the `prepack` script of the SDK. The manifest must be a
//       valid canonical `release` manifest (which pins every supported target) for the exact
//       version in the package's package.json. A missing, invalid, non-canonical or `local`
//       manifest, or one for another version, is refused.
//   node scripts/check-package-artifacts.mjs --private-test-local [<package directory>]
//       Private test packing only (scripts/private-test-pack.mjs). The manifest must be a valid
//       canonical `local` manifest for the exact version. A release manifest is refused here
//       too: test packing never takes, converts or overwrites one.
//
// The directory defaults to sdk/typescript; the argument exists so that tests can check an
// assembled copy of the package. The manifest is only read and validated, never written. The
// SDK package itself contains no native binary, so none is required here.
//
// What `prepack` does and does not enforce
// ----------------------------------------
// npm runs `prepack` for `npm pack` and `npm publish`, but not with `--ignore-scripts` (or the
// `ignore-scripts` configuration), and a tarball can be assembled without npm at all. This check
// is therefore a guard for the documented packaging workflow, not a security boundary that
// cannot be bypassed. A release workflow must run this check explicitly and verify the contents
// of the tarball it produced.
//
// It also checks that the WebAssembly module starts with the WebAssembly magic number; it does
// not check that the module is a build of the standard target.

import { existsSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  measureArtifact,
  readManifestFile,
  readSdkVersion,
  validateManifestBytes,
} from './native-manifest.mjs';

export const PACKAGE_MANIFEST_FILE = 'native-integrity.json';
export const PACKAGING_MODES = ['release', 'private-test-local'];

const REQUIRED = [
  ['dist/index.js', 'npm run build'],
  ['dist/node.js', 'npm run build'],
  ['dist/wasm.js', 'npm run build'],
  ['wasm/solqrypt_wasm.js', 'npm run build:wasm'],
  ['wasm/solqrypt_wasm_bg.wasm', 'npm run build:wasm'],
];

const MANIFEST_HELP = {
  release:
    'generate it from the release artifacts with `node scripts/native-manifest.mjs generate ' +
    '--channel release --target linux-x64-gnu=<file> --target win32-x64-msvc=<file> --out ' +
    'sdk/typescript/native-integrity.json`; a local manifest from `npm run build:node` is never ' +
    'accepted for release packaging',
  'private-test-local': 'build the addon with `npm run build:node`, which writes a local manifest',
};

/** Returns the problems that prevent packing `sdkDirectory` in `mode` (an empty list: none). */
export function packageArtifactProblems(sdkDirectory, { mode = 'release' } = {}) {
  if (!PACKAGING_MODES.includes(mode)) {
    return [`unknown packaging mode: ${String(mode)}`];
  }
  const problems = [];
  for (const [relativePath, command] of REQUIRED) {
    const path = join(sdkDirectory, relativePath);
    if (!existsSync(path) || statSync(path).size === 0) {
      problems.push(`missing or empty: ${relativePath} (generate it with \`${command}\`)`);
    }
  }

  // The module's leading bytes are read through the generator's descriptor-based reads, so a FIFO
  // or another special file is rejected instead of blocking the check.
  const wasmPath = join(sdkDirectory, 'wasm', 'solqrypt_wasm_bg.wasm');
  if (existsSync(wasmPath)) {
    try {
      const { header } = measureArtifact(wasmPath, { headerBytes: 4 });
      if (!header.equals(Buffer.from([0x00, 0x61, 0x73, 0x6d]))) {
        problems.push('wasm/solqrypt_wasm_bg.wasm is not a WebAssembly module');
      }
    } catch (error) {
      problems.push(
        `wasm/solqrypt_wasm_bg.wasm cannot be read: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  const channel = mode === 'release' ? 'release' : 'local';
  const manifestPath = join(sdkDirectory, PACKAGE_MANIFEST_FILE);
  if (!existsSync(manifestPath)) {
    problems.push(`missing: ${PACKAGE_MANIFEST_FILE} (${MANIFEST_HELP[mode]})`);
    return problems;
  }
  let sdkVersion;
  try {
    sdkVersion = readSdkVersion(join(sdkDirectory, 'package.json'));
  } catch (error) {
    problems.push(error instanceof Error ? error.message : String(error));
    return problems;
  }
  let bytes;
  try {
    bytes = readManifestFile(manifestPath);
  } catch (error) {
    problems.push(
      `${PACKAGE_MANIFEST_FILE} cannot be read: ${error instanceof Error ? error.message : String(error)}`,
    );
    return problems;
  }
  const validation = validateManifestBytes(bytes, { sdkVersion, channel });
  if (!validation.ok) {
    problems.push(
      `${PACKAGE_MANIFEST_FILE} is not a valid ${channel} manifest for SDK ${sdkVersion}: ` +
        `${validation.problem} (${MANIFEST_HELP[mode]})`,
    );
  }
  return problems;
}

function main(argv) {
  const testMode = argv[0] === '--private-test-local';
  const rest = testMode ? argv.slice(1) : argv;
  if (rest.length > 1 || rest[0]?.startsWith('--')) {
    console.error(
      'usage: check-package-artifacts.mjs [--private-test-local] [<package directory>]',
    );
    return 2;
  }
  const sdk =
    rest[0] === undefined
      ? join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'sdk', 'typescript')
      : resolve(rest[0]);
  const mode = testMode ? 'private-test-local' : 'release';
  const problems = packageArtifactProblems(sdk, { mode });
  if (problems.length > 0) {
    for (const problem of problems) {
      console.error(`FAIL: ${problem}`);
    }
    return 1;
  }
  console.log(
    testMode
      ? 'Package artifacts present: dist/, wasm/ and a local native integrity manifest (private test packing only).'
      : 'Package artifacts present: dist/, wasm/ and a release native integrity manifest.',
  );
  return 0;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = main(process.argv.slice(2));
}
