// Builds the Node.js native addon and copies it where the SDK looks for it:
//   sdk/typescript/native/solqrypt-node.<platform>-<arch>.node
//
// Usage: node scripts/build-node-addon.mjs [--debug]
//
// Requires a Rust toolchain. The artifact is not committed and not published.

import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const profile = process.argv.includes('--debug') ? 'debug' : 'release';

const libraryNames = {
  linux: 'libsolqrypt_node.so',
  darwin: 'libsolqrypt_node.dylib',
  win32: 'solqrypt_node.dll',
};
const libraryName = libraryNames[process.platform];
if (libraryName === undefined) {
  throw new Error(`Unsupported platform for the native addon: ${process.platform}`);
}

const buildArguments = ['build', '-p', 'solqrypt-node', '--locked'];
if (profile === 'release') {
  buildArguments.push('--release');
}
execFileSync('cargo', buildArguments, { cwd: root, stdio: 'inherit' });

const metadata = JSON.parse(
  execFileSync('cargo', ['metadata', '--format-version', '1', '--no-deps', '--locked'], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  }),
);

const source = join(metadata.target_directory, profile, libraryName);
const destination = join(
  root,
  'sdk',
  'typescript',
  'native',
  `solqrypt-node.${process.platform}-${process.arch}.node`,
);

mkdirSync(dirname(destination), { recursive: true });
copyFileSync(source, destination);
console.log(`Native addon written to ${destination}`);
