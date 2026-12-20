#!/usr/bin/env node
// Tests the SDK the way a consumer receives it: from the tarball that `npm pack` makes.
//
//   1. pack sdk/typescript as a private test package (scripts/private-test-pack.mjs): it requires
//      `npm run build`, `npm run build:wasm` and the local integrity manifest that
//      `npm run build:node` writes, and verifies the tarball; release packaging (`npm pack` with
//      its `prepack` check) accepts only a release manifest and is not used here;
//   2. check the tarball listing (LICENSE, README, WebAssembly files, the local integrity
//      manifest, nothing else);
//   3. install the tarball into an empty consumer project (no network, no scripts);
//   4. Node.js: load the WebAssembly backend from the installed package and run
//      ML-DSA-65 key generation, signing and verification;
//   5. TypeScript: compile a consumer without the DOM library and without Node.js types;
//   6. Chrome: load the installed package as native ES modules (an import map derived
//      from the installed `exports` map), initialise the backend by fetching the `.wasm`
//      file and run ML-DSA-65 key generation, signing and verification. The requests
//      Chrome makes are recorded: the Node.js entry must not be among them.
//
// Nothing is written to the repository: everything happens in a temporary directory.
// There is no bundler in this test: a bundler build of the package is NOT verified by it.
//
// Usage: node scripts/test-packed-consumer.mjs      (CHROME=<path> overrides the browser)

import { execFileSync, spawn, spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import { PRIVATE_TEST_SUFFIX, packPrivateTestSdk } from './private-test-pack.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const sdk = join(root, 'sdk', 'typescript');
const TSC = createRequire(import.meta.url).resolve('typescript/lib/tsc.js');
const TIMEOUT_MS = 5 * 60 * 1000;

const results = [];
function record(name, ok, detail = '') {
  results.push({ name, ok });
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail === '' ? '' : `: ${detail}`}`);
}
function finish(workspace) {
  rmSync(workspace, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  const failed = results.filter((result) => !result.ok).length;
  console.log(
    `Packed consumer results: ${String(results.length - failed)} passed, ${String(failed)} failed`,
  );
  process.exit(failed === 0 ? 0 : 1);
}

// Spawning the `npm` command directly fails on Windows (it is a `.cmd` shim that cannot run
// without a shell), so npm is run as `node <npm-cli.js>`. The path comes from npm_execpath,
// which npm sets for scripts it runs. The step is never skipped when it is missing.
const npmCli = process.env.npm_execpath;
if (npmCli === undefined || npmCli === '') {
  console.error(
    'FAIL: cannot locate the npm CLI: npm_execpath is not set. Run this script through npm ' +
      '(`npm run test:package`) or set npm_execpath to the absolute path of npm-cli.js.',
  );
  process.exit(1);
}
if (!existsSync(npmCli)) {
  console.error(
    `FAIL: cannot locate the npm CLI: npm_execpath points to "${npmCli}", which does not exist. ` +
      'Set npm_execpath to the absolute path of an existing npm-cli.js.',
  );
  process.exit(1);
}

const chrome =
  process.env.CHROME ??
  ['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium'].find(existsSync);
if (chrome === undefined) {
  console.error(
    'FAIL: no Chrome or Chromium found. Set CHROME=<path>. The browser step is not skipped.',
  );
  process.exit(1);
}

const workspace = mkdtempSync(join(tmpdir(), 'solqrypt-consumer-'));

// 1. Pack, as a private test package.
const packDirectory = join(workspace, 'pack');
mkdirSync(packDirectory);
let packed;
try {
  packed = packPrivateTestSdk({ sdkDirectory: sdk, destination: packDirectory, npmCli });
} catch (error) {
  console.error(
    `FAIL: private test packing failed (run \`npm run build\`, \`npm run build:wasm\` and ` +
      `\`npm run build:node\` first): ${error instanceof Error ? error.message : String(error)}`,
  );
  rmSync(workspace, { recursive: true, force: true });
  process.exit(1);
}
const tarballs = readdirSync(packDirectory).filter((name) => name.endsWith('.tgz'));
record(
  'private test packing produced exactly one tarball, named as a private test package',
  tarballs.length === 1 && tarballs[0].endsWith(PRIVATE_TEST_SUFFIX),
  tarballs.join(', '),
);
const tarball = packed.tarball;
record(
  'the tarball carries a local integrity manifest for this SDK version (checked inside the tarball)',
  packed.manifest.channel === 'local',
  `channel=${packed.manifest.channel}`,
);

// 2. Tarball listing.
const listing = execFileSync('tar', ['-tzf', tarball], { encoding: 'utf8' })
  .split(/\r?\n/)
  .filter((line) => line !== '')
  .map((line) => line.replace(/^package\//, ''));
for (const required of [
  'package.json',
  'LICENSE',
  'README.md',
  'dist/index.js',
  'dist/wasm.js',
  'dist/node.js',
  'types/wasm-glue.d.ts',
  'wasm/solqrypt_wasm.js',
  'wasm/solqrypt_wasm_bg.wasm',
  'native-integrity.json',
]) {
  record(`tarball contains ${required}`, listing.includes(required));
}
const allowedPath =
  /^(package\.json|README\.md|LICENSE|native-integrity\.json|dist\/.+|src\/.+\.ts|types\/wasm-glue\.d\.ts|wasm\/solqrypt_wasm\.js|wasm\/solqrypt_wasm_bg\.wasm)$/;
const unexpected = listing.filter((path) => !allowedPath.test(path));
record(
  'tarball contains only the intended distribution files',
  unexpected.length === 0,
  unexpected.join(', '),
);

// 3. Install into an empty consumer project.
const consumer = join(workspace, 'consumer');
mkdirSync(consumer);
writeFileSync(
  join(consumer, 'package.json'),
  JSON.stringify({ name: 'solqrypt-consumer', private: true, type: 'module' }),
);
const install = spawnSync(
  process.execPath,
  [npmCli, 'install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', tarball],
  { cwd: consumer, encoding: 'utf8' },
);
record(
  'tarball installs into a clean project without network access',
  install.status === 0,
  install.stderr.trim(),
);
const installedRoot = join(consumer, 'node_modules', '@solqrypt', 'sdk');
if (install.status !== 0 || !existsSync(join(installedRoot, 'package.json'))) {
  finish(workspace);
}
const installedManifest = JSON.parse(readFileSync(join(installedRoot, 'package.json'), 'utf8'));
record(
  'installed package keeps private=true, MIT and no native optional dependencies',
  installedManifest.private === true &&
    installedManifest.license === 'MIT' &&
    installedManifest.optionalDependencies === undefined,
);
record(
  'installed package carries the SDK local integrity manifest byte for byte',
  existsSync(join(installedRoot, 'native-integrity.json')) &&
    readFileSync(join(installedRoot, 'native-integrity.json')).equals(
      readFileSync(join(sdk, 'native-integrity.json')),
    ),
);
const rootLicense = readFileSync(join(root, 'LICENSE'), 'utf8');
record(
  'installed LICENSE is the repository MIT license',
  readFileSync(join(installedRoot, 'LICENSE'), 'utf8') === rootLicense &&
    rootLicense.startsWith('MIT License'),
);

// 4. Node.js.
writeFileSync(
  join(consumer, 'smoke.mjs'),
  `
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { loadWasmBackend } from '@solqrypt/sdk/wasm';
import * as glue from '@solqrypt/sdk/wasm/glue';

const wasm = await readFile(fileURLToPath(import.meta.resolve('@solqrypt/sdk/wasm/module')));
const backend = await loadWasmBackend({ glue, wasm });
const scheme = await backend.signatureScheme('ML-DSA-65');
const pair = await scheme.generateKeyPair();
const message = new TextEncoder().encode('packed tarball, Node.js');
const signature = await scheme.sign(pair.privateKey, message);
await scheme.verify(pair.publicKey, message, signature);
let rejected = false;
try {
  await scheme.verify(pair.publicKey, new TextEncoder().encode('other'), signature);
} catch (error) {
  rejected = error.code === 'VERIFICATION_FAILED';
}
pair.privateKey.destroy();
console.log(JSON.stringify({ runtime: backend.runtime, signature: signature.length, rejected }));
`,
);
const node = spawnSync(process.execPath, ['smoke.mjs'], { cwd: consumer, encoding: 'utf8' });
let nodeReport;
try {
  nodeReport = JSON.parse(node.stdout);
} catch {
  nodeReport = undefined;
}
record(
  'Node.js: WebAssembly backend from the installed tarball signs and verifies with ML-DSA-65',
  node.status === 0 &&
    nodeReport?.runtime === 'wasm' &&
    nodeReport.signature === 3309 &&
    nodeReport.rejected === true,
  node.status === 0 ? '' : node.stderr.trim().split(/\r?\n/).slice(0, 3).join(' | '),
);

// 5. TypeScript consumer: ES2023 library only, no DOM, no Node.js types.
writeFileSync(
  join(consumer, 'tsconfig.json'),
  JSON.stringify({
    compilerOptions: {
      target: 'ES2023',
      lib: ['ES2023'],
      types: [],
      module: 'NodeNext',
      moduleResolution: 'NodeNext',
      strict: true,
      skipLibCheck: false,
      noEmit: true,
    },
    include: ['consumer.ts'],
  }),
);
writeFileSync(
  join(consumer, 'consumer.ts'),
  `
import { ALGORITHMS } from '@solqrypt/sdk';
import { loadNodeBackend } from '@solqrypt/sdk/node';
import { loadWasmBackend } from '@solqrypt/sdk/wasm';
import * as glue from '@solqrypt/sdk/wasm/glue';

export const names = Object.keys(ALGORITHMS);
export const backends = [
  loadWasmBackend({ glue, wasm: new Uint8Array(0) }),
  loadNodeBackend({ addonPath: 'solqrypt.node' }),
];
`,
);
const tsc = spawnSync(process.execPath, [TSC, '-p', 'tsconfig.json'], {
  cwd: consumer,
  encoding: 'utf8',
});
record(
  'TypeScript: installed declarations compile without DOM, without Node.js types, skipLibCheck=false',
  tsc.status === 0,
  `${tsc.stdout}${tsc.stderr}`.trim().split(/\r?\n/).slice(0, 3).join(' | '),
);

// 6. Chrome. The import map is derived from the installed `exports` map using the
//    conditions a browser applies (`import`, `browser`, `default`; never `node`).
const PREFIX = '/node_modules/@solqrypt/sdk/';
const imports = {};
for (const [subpath, target] of Object.entries(installedManifest.exports)) {
  if (subpath === './package.json') {
    continue;
  }
  const file =
    typeof target === 'string'
      ? target
      : Object.entries(target).find(([condition]) =>
          ['import', 'browser', 'default'].includes(condition),
        )?.[1];
  if (typeof file === 'string') {
    imports[subpath === '.' ? '@solqrypt/sdk' : `@solqrypt/sdk/${subpath.slice(2)}`] =
      PREFIX + file.replace(/^\.\//, '');
  }
}
record(
  'browser import map has no entry for the Node.js entry point',
  imports['@solqrypt/sdk/node'] === undefined && imports['@solqrypt/sdk/wasm'] !== undefined,
  Object.keys(imports).join(', '),
);

const page = `<!doctype html>
<meta charset="utf-8">
<title>SolQrypt packed consumer</title>
<script type="importmap">${JSON.stringify({ imports })}</script>
<script type="module">
const report = { checks: [], fatal: null };
const check = (name, ok, detail = '') => report.checks.push({ name, ok, detail });
try {
  const { loadWasmBackend } = await import('@solqrypt/sdk/wasm');
  const glue = await import('@solqrypt/sdk/wasm/glue');
  const wasmUrl = new URL(${JSON.stringify(imports['@solqrypt/sdk/wasm/module'] ?? '')}, location.href);
  const backend = await loadWasmBackend({ glue, wasm: wasmUrl });
  check('backend runtime is wasm', backend.runtime === 'wasm', backend.runtime);
  const scheme = await backend.signatureScheme('ML-DSA-65');
  const pair = await scheme.generateKeyPair();
  const message = new TextEncoder().encode('packed tarball, Chrome');
  const signature = await scheme.sign(pair.privateKey, message);
  await scheme.verify(pair.publicKey, message, signature);
  check('ML-DSA-65 key generation, signing and verification', signature.length === 3309 && pair.publicKey.bytes.length === 1952, signature.length + '/' + pair.publicKey.bytes.length);
  let code = 'none';
  try { await scheme.verify(pair.publicKey, new TextEncoder().encode('other'), signature); } catch (error) { code = error.code; }
  check('a modified message is rejected', code === 'VERIFICATION_FAILED', code);
  pair.privateKey.destroy();
  let nodeEntry = 'resolved';
  try { await import('@solqrypt/sdk/node'); } catch { nodeEntry = 'rejected'; }
  check('the Node.js entry point cannot be resolved in the browser', nodeEntry === 'rejected', nodeEntry);
} catch (error) {
  report.fatal = String(error && error.stack ? error.stack : error);
}
await fetch('/report', { method: 'POST', body: JSON.stringify(report) });
</script>`;

const TYPES = {
  '.js': 'text/javascript',
  '.wasm': 'application/wasm',
  '.json': 'application/json',
};
const requested = [];
const servedJavaScript = [];
let browserReport;
let reportReceived;
const reported = new Promise((done) => {
  reportReceived = done;
});
const server = createServer((request, response) => {
  const url = new URL(request.url ?? '/', 'http://127.0.0.1');
  if (request.method === 'POST' && url.pathname === '/report') {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      browserReport = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      response.writeHead(204).end();
      reportReceived();
    });
  } else if (url.pathname === '/') {
    response.writeHead(200, { 'content-type': 'text/html' }).end(page);
  } else if (url.pathname.startsWith(PREFIX)) {
    requested.push(url.pathname);
    const base = installedRoot + sep;
    const path = normalize(join(installedRoot, url.pathname.slice(PREFIX.length)));
    if (!path.startsWith(base) || !existsSync(path)) {
      response.writeHead(404).end();
      return;
    }
    const extension = path.slice(path.lastIndexOf('.'));
    const body = readFileSync(path);
    if (extension === '.js') {
      servedJavaScript.push([url.pathname, body.toString('utf8')]);
    }
    response
      .writeHead(200, { 'content-type': TYPES[extension] ?? 'application/octet-stream' })
      .end(body);
  } else {
    requested.push(url.pathname);
    response.writeHead(404).end();
  }
});
await new Promise((done) => server.listen(0, '127.0.0.1', done));
const { port } = server.address();

const profile = mkdtempSync(join(tmpdir(), 'solqrypt-chrome-'));
console.log(`Browser: ${spawnSync(chrome, ['--version'], { encoding: 'utf8' }).stdout.trim()}`);
const child = spawn(
  chrome,
  [
    '--headless=new',
    '--no-sandbox',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--no-first-run',
    `--user-data-dir=${profile}`,
    `http://127.0.0.1:${String(port)}/`,
  ],
  { stdio: 'ignore' },
);
const timer = setTimeout(() => reportReceived(), TIMEOUT_MS);
await reported;
clearTimeout(timer);
const exited = new Promise((done) => child.once('exit', done));
child.kill('SIGKILL');
await exited;
server.close();
// Chrome's helper processes can still write into the profile for a moment after the main
// process is gone, so removing it can fail with ENOTEMPTY or EBUSY. That must not fail the test.
try {
  rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
} catch (error) {
  console.warn(`WARN: could not remove the temporary Chrome profile ${profile}: ${error.code}`);
}

if (browserReport === undefined) {
  record('Chrome produced a report before the timeout', false);
} else if (browserReport.fatal !== null) {
  record('Chrome page ran to completion', false, browserReport.fatal.split(/\r?\n/)[0]);
} else {
  for (const entry of browserReport.checks) {
    record(`Chrome: ${entry.name}`, entry.ok, entry.detail);
  }
}

const requestedFiles = requested
  .filter((path) => path.startsWith(PREFIX))
  .map((path) => path.slice(PREFIX.length));
record(
  'Chrome loaded the WebAssembly entry, the glue and the .wasm file from the installed package',
  ['dist/wasm.js', 'wasm/solqrypt_wasm.js', 'wasm/solqrypt_wasm_bg.wasm'].every((file) =>
    requestedFiles.includes(file),
  ),
  requestedFiles.join(', '),
);
// Chrome asks for /favicon.ico on its own; it is not a package file and is answered with 404.
const unexpectedRequests = requested.filter(
  (path) => path !== '/favicon.ico' && (path.endsWith('/dist/node.js') || !path.startsWith(PREFIX)),
);
record(
  'Chrome never requested the Node.js entry point or a path outside the package',
  unexpectedRequests.length === 0,
  unexpectedRequests.join(', '),
);
const nodeOnly = servedJavaScript
  .filter(([, code]) => /['"]node:|\brequire\s*\(/.test(code))
  .map(([path]) => path);
record(
  'no module that Chrome loaded imports a Node.js built-in',
  nodeOnly.length === 0,
  nodeOnly.join(', '),
);

finish(workspace);
