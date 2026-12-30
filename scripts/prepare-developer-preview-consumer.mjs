// Reinstall the exact already-verified P2 tarballs and consumer lock for P3.
import assert from 'node:assert/strict';
import {
  constants,
  copyFileSync,
  mkdirSync,
  readdirSync,
  realpathSync,
  writeFileSync,
} from 'node:fs';
import { join, resolve, sep } from 'node:path';
import {
  root,
  sdkName,
  registryName,
  version,
  lockHash,
  regular,
  json,
  npm,
  sha256,
  integrity,
  pinnedClosure,
  validateConsumerLock,
} from './developer-preview-common.mjs';

const [p2Arg, mode, consumerArg, manifestHash, p2Tree, ...rest] = process.argv.slice(2);
assert(p2Arg && consumerArg && !rest.length && (mode === 'native' || mode === 'wasm'));
const evidence = realpathSync(resolve(p2Arg));
const consumer = realpathSync(resolve(consumerArg));
assert(!consumer.startsWith(root + sep) && consumer !== root);
assert.deepEqual(readdirSync(consumer), [], 'consumer must be empty');
const bundle = join(evidence, 'bundle');
const manifestPath = join(bundle, 'preview-manifest.json');
assert.equal(sha256(regular(manifestPath)), manifestHash);
const manifest = json(manifestPath);
assert.equal(manifest.schema, 'solqrypt-private-developer-preview-v1');
assert.equal(manifest.channel, 'private-test-local');
assert.equal(manifest.source.tree, p2Tree);
assert.equal(manifest.source.lockHash, lockHash);
assert.equal(manifest.target, 'linux-x64-gnu');
assert.equal(manifest.nativeIntegrity.channel, 'local');
const closure = pinnedClosure();
assert.deepEqual(manifest.expectedProductionClosure, closure);
const nativeName = '@solqrypt/sdk-native-linux-x64-gnu';
assert.deepEqual(
  manifest.packages.map((p) => p.name),
  [sdkName, registryName, nativeName],
);
const reports = json(join(evidence, 'consumers/consumer-results.json'));
assert.equal(reports.manifestHash, manifestHash);
const report = reports.reports.find((r) => r.mode === mode);
assert(report && report.registryImported && report.installedPaths);
assert.equal(report.runtime, mode === 'native' ? 'node-native' : 'wasm');
const own = manifest.packages.filter((entry) => mode === 'native' || entry.name !== nativeName);
assert.equal(report.thirdParty, closure.length);
assert.equal(report.packages, closure.length + own.length);
assert.deepEqual(
  report.localTarballs,
  own.map((p) => ({ name: p.name, sha256: p.sha256 })),
);

const dependencies = Object.fromEntries(own.map((p) => [p.name, 'file:artifacts/' + p.file]));
dependencies['@solana/kit'] = '8.7.0';
const packageBytes = regular(join(evidence, 'consumers', mode + '-consumer-package.json'));
const lockBytes = regular(join(evidence, 'consumers', mode + '-consumer-lock.json'));
assert.equal(sha256(lockBytes), report.lockSha256);
assert.deepEqual(JSON.parse(packageBytes), {
  name: 'solqrypt-local-preview-consumer',
  private: true,
  type: 'module',
  dependencies,
});
const lock = JSON.parse(lockBytes);
validateConsumerLock(lock, own, closure, dependencies);
mkdirSync(join(consumer, 'artifacts'));
for (const entry of own) {
  assert.equal(entry.version, version);
  assert.equal(
    entry.file,
    entry.name.slice(1).replace('/', '-') + '-' + version + '-private-test-local.tgz',
  );
  const bytes = regular(join(bundle, entry.file));
  assert.equal(bytes.length, entry.bytes);
  assert.equal(sha256(bytes), entry.sha256);
  assert.equal(integrity(bytes), entry.integrity);
  writeFileSync(join(consumer, 'artifacts', entry.file), bytes, { flag: 'wx' });
}
writeFileSync(join(consumer, 'package.json'), packageBytes, { flag: 'wx' });
writeFileSync(join(consumer, 'package-lock.json'), lockBytes, { flag: 'wx' });
npm(['ci', '--omit=dev'], consumer);
assert(
  regular(join(consumer, 'package-lock.json')).equals(lockBytes),
  'lock changed during install',
);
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
const entries = Object.entries(lock.packages).filter(([path]) => path !== '');
assert.deepEqual(names.sort(), entries.map(([path]) => path.slice('node_modules/'.length)).sort());
for (const [path, entry] of entries) {
  const directory = join(consumer, path);
  assert.equal(realpathSync(directory), directory);
  const installed = json(join(directory, 'package.json'));
  assert.equal(installed.name, path.slice('node_modules/'.length));
  assert.equal(installed.version, entry.version);
}
for (const entry of own) {
  const directory = join(modules, entry.name);
  assert.equal(json(join(directory, 'package.json')).private, true);
  // All shipped files match the P2 inventory byte for byte.
  for (const [path, expected] of Object.entries(entry.inventory)) {
    assert(
      /^[a-zA-Z0-9_./-]+$/.test(path) && !path.startsWith('/') && !path.split('/').includes('..'),
    );
    const bytes = regular(join(directory, path));
    assert.equal(bytes.length, expected.bytes);
    assert.equal(sha256(bytes), expected.sha256);
  }
}
for (const file of ['load-backend.mjs', 'crypto.mjs', 'registry.mjs']) {
  copyFileSync(
    join(root, 'examples/developer-preview', file),
    join(consumer, file),
    constants.COPYFILE_EXCL,
  );
}
console.log(`PASS ${mode}: exact P2 lock and local tarballs reinstalled in detached consumer`);
