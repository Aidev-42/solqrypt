#!/usr/bin/env node
/**
 * Runs the SDK conformance cases and the cross-runtime interoperability checks
 * against the WebAssembly module inside a real Chrome (headless, system install).
 *
 * Steps:
 *   1. compile the SDK, the shared cases and the page with `tsc`;
 *   2. let the Node.js native addon produce an interoperability bundle;
 *   3. serve the page and the generated WebAssembly module on 127.0.0.1;
 *   4. start Chrome, which runs the cases and posts its report;
 *   5. let the native addon consume the bundle that the browser produced.
 *
 * Nothing is skipped silently: a missing Chrome, a missing module or a missing
 * addon is a failure. Environment: CHROME=<path to chrome>, REPORT=<json file>.
 */

import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const sdk = join(root, 'sdk', 'typescript');
const buildDir = join(sdk, '.browser-build');
const wasmDir = join(sdk, 'wasm');
const fixtureDir = join(root, 'packages', 'keystore', 'tests', 'fixtures', 'keystore-v1');
const pageDir = join(sdk, 'test-browser');
const TIMEOUT_MS = 10 * 60 * 1000;

function fail(message) {
  console.error(`FAIL: ${message}`);
  process.exit(1);
}

const chrome =
  process.env.CHROME ??
  ['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium'].find(existsSync);
if (!chrome || !existsSync(chrome)) {
  fail('no Chrome found; set CHROME=<path>. This test does not fall back to anything else.');
}
for (const name of ['solqrypt_wasm.js', 'solqrypt_wasm_bg.wasm']) {
  if (!existsSync(join(wasmDir, name))) {
    fail(`${name} is missing; run the WebAssembly build first`);
  }
}

// 1. Compile.
const require = createRequire(import.meta.url);
const tsc = require.resolve('typescript/bin/tsc');
rmSync(buildDir, { recursive: true, force: true });
const compile = spawnSync(process.execPath, [tsc, '-p', join(sdk, 'tsconfig.browser.json')], {
  stdio: 'inherit',
});
if (compile.status !== 0) {
  fail('TypeScript compilation of the browser test page failed');
}

// 2. Native bundle.
const { loadNodeBackend } = await import(pathToFileURL(join(buildDir, 'src', 'node.js')).href);
const interop = await import(
  pathToFileURL(join(buildDir, 'test', 'conformance', 'interop.js')).href
);
const nativeBackend = await loadNodeBackend({
  addonPath: join(sdk, 'native', `solqrypt-node.${process.platform}-${process.arch}.node`),
});
const nativeBundle = await interop.produceBundle(nativeBackend);

// Keystore v1 vectors, served as hexadecimal text.
const vectorNames = [
  'ml-kem-768.sqk',
  'ml-kem-768.ciphertext',
  'ml-kem-768.shared-secret',
  'ml-dsa-65.sqk',
  'ml-dsa-65.public',
  'ml-dsa-65.signature',
];
const vectors = {
  password: 'solqrypt-keystore-v1-test-vector-password',
  message: 'SolQrypt keystore v1 regression vector',
  context: 'keystore-v1-fixture',
  files: Object.fromEntries(
    vectorNames.map((name) => [name, readFileSync(join(fixtureDir, `${name}.hex`), 'utf8').trim()]),
  ),
};

// 3. Server.
const TYPES = {
  '.js': 'text/javascript',
  '.html': 'text/html',
  '.wasm': 'application/wasm',
  '.json': 'application/json',
};
let report;
let resolveReport;
const reported = new Promise((done) => {
  resolveReport = done;
});
const pageErrors = [];

function serveFile(response, base, relative) {
  const path = normalize(join(base, relative));
  if (!path.startsWith(base + sep) || !existsSync(path)) {
    response.writeHead(404).end();
    return;
  }
  const extension = path.slice(path.lastIndexOf('.'));
  response.writeHead(200, { 'content-type': TYPES[extension] ?? 'application/octet-stream' });
  response.end(readFileSync(path));
}

function readBody(request) {
  return new Promise((done) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => done(Buffer.concat(chunks).toString('utf8')));
  });
}

const server = createServer(async (request, response) => {
  const url = new URL(request.url ?? '/', 'http://127.0.0.1');
  if (request.method === 'POST' && url.pathname === '/report') {
    report = JSON.parse(await readBody(request));
    response.writeHead(204).end();
    resolveReport();
  } else if (request.method === 'POST' && url.pathname === '/page-error') {
    pageErrors.push(await readBody(request));
    response.writeHead(204).end();
  } else if (url.pathname === '/') {
    serveFile(response, pageDir, 'index.html');
  } else if (url.pathname === '/vectors.json') {
    response.writeHead(200, { 'content-type': TYPES['.json'] }).end(JSON.stringify(vectors));
  } else if (url.pathname === '/interop/native.json') {
    response.writeHead(200, { 'content-type': TYPES['.json'] }).end(JSON.stringify(nativeBundle));
  } else if (url.pathname.startsWith('/app/')) {
    serveFile(response, buildDir, url.pathname.slice('/app/'.length));
  } else if (url.pathname.startsWith('/wasm/')) {
    serveFile(response, wasmDir, url.pathname.slice('/wasm/'.length));
  } else {
    response.writeHead(404).end();
  }
});
await new Promise((done) => server.listen(0, '127.0.0.1', done));
const { port } = server.address();

// 4. Chrome.
const version = spawnSync(chrome, ['--version'], { encoding: 'utf8' }).stdout.trim();
console.log(`Browser: ${version}`);
const profile = mkdtempSync(join(tmpdir(), 'solqrypt-chrome-'));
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
const timer = setTimeout(() => resolveReport(), TIMEOUT_MS);
await reported;
clearTimeout(timer);
child.kill('SIGKILL');
server.close();
rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });

if (!report) {
  fail('Chrome produced no report before the timeout');
}
if (report.fatal) {
  fail(`the page failed before finishing: ${report.fatal}`);
}

// 5. The native addon consumes what the browser produced.
const results = [...report.results];
try {
  await interop.consumeBundle(nativeBackend, report.interopOut);
  results.push({
    name: 'interop: Node.js native consumes the Chrome WebAssembly bundle',
    status: 'PASS',
    detail: '',
  });
} catch (error) {
  results.push({
    name: 'interop: Node.js native consumes the Chrome WebAssembly bundle',
    status: 'FAIL',
    detail: error instanceof Error ? error.message : 'non-Error thrown',
  });
}

let failed = 0;
for (const result of results) {
  if (result.status !== 'PASS') {
    failed += 1;
  }
  console.log(`${result.status} ${result.name}${result.detail ? `\n     ${result.detail}` : ''}`);
}
for (const message of pageErrors) {
  console.log(`PAGE ERROR ${message}`);
}
console.log(`User agent: ${report.userAgent}`);
console.log(`Secure context: ${String(report.secureContext)}; module: ${report.wasmVersion}`);
console.log(`Browser results: ${String(results.length - failed)} passed, ${String(failed)} failed`);
if (process.env.REPORT) {
  writeFileSync(
    process.env.REPORT,
    JSON.stringify({ chrome: version, ...report, results }, null, 2),
  );
}
process.exit(failed === 0 && pageErrors.length === 0 ? 0 : 1);
