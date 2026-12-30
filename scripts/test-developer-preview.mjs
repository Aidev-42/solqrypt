// Test the installed SDK + Registry in separate clean consumers. No RPC, no wallet.
import assert from 'node:assert/strict';
import {
  copyFileSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve, sep } from 'node:path';
import {
  root,
  sdkName,
  registryName,
  version,
  lockHash,
  regular,
  json,
  run,
  git,
  npm,
  sha256,
  integrity,
  outsideRepo,
  pinnedClosure,
  makeConsumerLock,
  validateConsumerLock,
} from './developer-preview-common.mjs';

const [bundleArg, evidenceArg, manifestHash, ...rest] = process.argv.slice(2);
assert(
  bundleArg && evidenceArg && /^[a-f0-9]{64}$/.test(manifestHash ?? '') && !rest.length,
  'usage: node scripts/test-developer-preview.mjs BUNDLE EVIDENCE MANIFEST_SHA256',
);
const bundle = realpathSync(resolve(bundleArg));
const evidence = outsideRepo(evidenceArg);
const manifestPath = join(bundle, 'preview-manifest.json');
assert.equal(sha256(regular(manifestPath)), manifestHash);
const manifest = json(manifestPath);
assert.equal(manifest.schema, 'solqrypt-private-developer-preview-v1');
assert.equal(manifest.channel, 'private-test-local');
assert.equal(manifest.source.tree, git(['write-tree']));
assert.equal(manifest.source.lockHash, lockHash);
git(['diff', '--exit-code', '--quiet']);
assert.equal(manifest.target, 'linux-x64-gnu');
assert.equal(manifest.nativeIntegrity.channel, 'local');
const closure = pinnedClosure();
assert.deepEqual(manifest.expectedProductionClosure, closure);
const nativeName = '@solqrypt/sdk-native-linux-x64-gnu';
assert.deepEqual(
  manifest.packages.map((entry) => entry.name),
  [sdkName, registryName, nativeName],
);
for (const entry of manifest.packages) {
  assert.equal(entry.version, version);
  assert.equal(
    entry.file,
    entry.name.slice(1).replace('/', '-') + '-' + version + '-private-test-local.tgz',
  );
  const bytes = regular(join(bundle, entry.file));
  assert.equal(bytes.length, entry.bytes);
  assert.equal(sha256(bytes), entry.sha256);
  assert.equal(integrity(bytes), entry.integrity);
}
assert.deepEqual(
  readdirSync(bundle).sort(),
  ['preview-manifest.json', ...manifest.packages.map((p) => p.file)].sort(),
);
mkdirSync(evidence, { mode: 0o700 });
const reports = [];
const runtimeCheck = `
import assert from 'node:assert/strict';
import { readFile, realpath } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const mode = process.argv[2];
const modules = await realpath(join(process.cwd(), 'node_modules'));
async function check(specifier, expected) {
  const resolved = await realpath(fileURLToPath(import.meta.resolve(specifier)));
  assert.equal(resolved, join(modules, expected));
}
await check('@solqrypt/sdk', '@solqrypt/sdk/dist/index.js');
await check('@solqrypt/registry', '@solqrypt/registry/dist/index.js');
const { RegistryClient, backendAuthorizer } = await import('@solqrypt/registry');
assert.equal(typeof RegistryClient.create, 'function');
assert.equal(typeof backendAuthorizer, 'function');
let backend;
if (mode === 'native') {
  await check('@solqrypt/sdk/node', '@solqrypt/sdk/dist/node.js');
  const { loadNodeBackend } = await import('@solqrypt/sdk/node');
  backend = await loadNodeBackend();
  const addon = join(modules, '@solqrypt/sdk-native-linux-x64-gnu/solqrypt-node.node');
  assert((process.report.getReport().sharedObjects ?? []).includes(addon));
  assert.equal(backend.runtime, 'node-native');
} else {
  assert.equal(mode, 'wasm');
  await check('@solqrypt/sdk/wasm', '@solqrypt/sdk/dist/wasm.js');
  await check('@solqrypt/sdk/wasm/glue', '@solqrypt/sdk/wasm/solqrypt_wasm.js');
  await check('@solqrypt/sdk/wasm/module', '@solqrypt/sdk/wasm/solqrypt_wasm_bg.wasm');
  const { loadWasmBackend } = await import('@solqrypt/sdk/wasm');
  const glue = await import('@solqrypt/sdk/wasm/glue');
  const bytes = await readFile(new URL(import.meta.resolve('@solqrypt/sdk/wasm/module')));
  backend = await loadWasmBackend({glue, wasm: bytes});
  assert.equal(backend.runtime, 'wasm');
  assert(!(process.report.getReport().sharedObjects ?? []).some((p) => p.endsWith('solqrypt-node.node')));
}
console.log(JSON.stringify({runtime: backend.runtime, registryImported: true, installedPaths: true}));
`;

function installedInventory(directory) {
  const files = [];
  function walk(path, prefix = '') {
    for (const name of readdirSync(path)) {
      const current = join(path, name);
      const relative = prefix + name;
      const stat = lstatSync(current);
      assert(!stat.isSymbolicLink(), 'local package symlink');
      if (stat.isDirectory()) walk(current, relative + '/');
      else {
        assert(stat.isFile());
        const bytes = regular(current);
        files.push([relative, { bytes: bytes.length, sha256: sha256(bytes) }]);
      }
    }
  }
  walk(directory);
  return Object.fromEntries(files.sort(([a], [b]) => a.localeCompare(b, 'en')));
}

function checkInstalled(consumer, lock, own) {
  const modules = join(consumer, 'node_modules');
  assert.equal(realpathSync(modules), modules);
  const names = [];
  for (const item of readdirSync(modules)) {
    if (item === '.bin' || item === '.package-lock.json') continue;
    if (item.startsWith('@')) {
      assert.equal(realpathSync(join(modules, item)), join(modules, item));
      for (const scoped of readdirSync(join(modules, item))) names.push(item + '/' + scoped);
    } else names.push(item);
  }
  const packages = Object.entries(lock.packages).filter(([path]) => path !== '');
  assert.deepEqual(
    names.sort(),
    packages.map(([path]) => path.slice('node_modules/'.length)).sort(),
  );
  for (const [path, entry] of packages) {
    const directory = join(consumer, path);
    assert.equal(realpathSync(directory), directory);
    const installed = json(join(directory, 'package.json'));
    assert.equal(installed.name, path.slice('node_modules/'.length));
    assert.equal(installed.version, entry.version);
    assert(!installed.workspaces);
  }
  for (const entry of own) {
    const directory = join(modules, entry.name);
    assert.equal(json(join(directory, 'package.json')).private, true);
    assert.deepEqual(installedInventory(directory), entry.inventory);
  }
  // npm may create executable symlinks for third-party CLIs. They must resolve
  // inside this consumer, not a workspace, global installation or other path.
  function checkLinks(directory) {
    for (const name of readdirSync(directory)) {
      const path = join(directory, name);
      const stat = lstatSync(path);
      if (stat.isSymbolicLink())
        assert(realpathSync(path).startsWith(modules + sep), 'external symlink');
      else if (stat.isDirectory()) checkLinks(path);
    }
  }
  checkLinks(modules);
}

for (const mode of ['wasm', 'native']) {
  const consumer = mkdtempSync(join(dirname(evidence), '.m63-consumer-'));
  try {
    assert(!consumer.startsWith(root + sep));
    const own = manifest.packages.filter((entry) => mode === 'native' || entry.name !== nativeName);
    mkdirSync(join(consumer, 'artifacts'));
    for (const entry of own)
      copyFileSync(join(bundle, entry.file), join(consumer, 'artifacts', entry.file));
    const dependencies = Object.fromEntries(
      own.map((entry) => [entry.name, 'file:artifacts/' + entry.file]),
    );
    // Explicit direct Kit dependency for the external sample. Create a lock
    // using the approved production closure; do not resolve ranges afresh.
    dependencies['@solana/kit'] = '8.7.0';
    writeFileSync(
      join(consumer, 'package.json'),
      JSON.stringify(
        {
          name: 'solqrypt-local-preview-consumer',
          private: true,
          type: 'module',
          dependencies,
        },
        null,
        2,
      ) + '\n',
      { flag: 'wx' },
    );
    const lockPath = join(consumer, 'package-lock.json');
    const lock = makeConsumerLock(
      json(join(root, 'package-lock.json')),
      own,
      closure,
      dependencies,
    );
    validateConsumerLock(lock, own, closure, dependencies);
    writeFileSync(lockPath, JSON.stringify(lock, null, 2) + '\n', { flag: 'wx' });
    const lockBytes = regular(lockPath);
    // Verify copied source tarballs immediately before the offline install.
    for (const entry of own)
      assert.equal(sha256(regular(join(consumer, 'artifacts', entry.file))), entry.sha256);
    npm(['ci', '--omit=dev'], consumer);
    assert(regular(lockPath).equals(lockBytes), 'consumer lock changed during install');
    checkInstalled(consumer, lock, own);
    writeFileSync(join(consumer, 'check.mjs'), runtimeCheck, { flag: 'wx' });
    const env = { ...process.env };
    delete env.NODE_PATH;
    delete env.NODE_OPTIONS;
    const result = JSON.parse(run(process.execPath, ['check.mjs', mode], { cwd: consumer, env }));
    assert.equal(result.runtime, mode === 'native' ? 'node-native' : 'wasm');
    assert.equal(result.registryImported, true);
    assert.equal(result.installedPaths, true);
    writeFileSync(
      join(evidence, mode + '-consumer-package.json'),
      regular(join(consumer, 'package.json')),
      { flag: 'wx' },
    );
    writeFileSync(join(evidence, mode + '-consumer-lock.json'), lockBytes, { flag: 'wx' });
    reports.push({
      mode,
      ...result,
      packages: Object.keys(lock.packages).length - 1,
      thirdParty: closure.length,
      lockSha256: sha256(lockBytes),
      localTarballs: own.map((entry) => ({ name: entry.name, sha256: entry.sha256 })),
    });
    console.log(`PASS ${mode}: detached install, exact closure, installed files, runtime identity`);
  } finally {
    rmSync(consumer, { recursive: true });
  }
}
writeFileSync(
  join(evidence, 'consumer-results.json'),
  JSON.stringify({ manifestHash, reports }, null, 2) + '\n',
  { flag: 'wx' },
);
console.log('PASS both detached private consumers; no RPC or wallet use');
