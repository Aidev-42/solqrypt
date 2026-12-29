// Pack one private local SDK + Registry + host native bundle. Never publish.
import assert from 'node:assert/strict';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import {
  root,
  sdkDirectory,
  registryDirectory,
  sdkName,
  registryName,
  version,
  sha256,
  integrity,
  regular,
  json,
  run,
  git,
  npm,
  outsideRepo,
  inspectArchive,
  sourceInventory,
  pinnedClosure,
  lockHash,
} from './developer-preview-common.mjs';
import { packPrivateTestSdk, npmTarballName, PRIVATE_TEST_SUFFIX } from './private-test-pack.mjs';
import {
  createPlatformPackage,
  hostTargetId,
  PLATFORM_TARGETS,
  ADDON_FILE,
} from './make-platform-package.mjs';

const [destinationArg, patchSha256, ...rest] = process.argv.slice(2);
assert(
  destinationArg && /^[a-f0-9]{64}$/.test(patchSha256 ?? '') && !rest.length,
  'usage: node scripts/pack-developer-preview.mjs DESTINATION PATCH_SHA256',
);
const destination = outsideRepo(destinationArg);
const tree = git(['write-tree']);
git(['diff', '--exit-code', '--quiet']);
const closure = pinnedClosure();
const sdkManifest = json(join(sdkDirectory, 'package.json'));
const registryManifest = json(join(registryDirectory, 'package.json'));
for (const [manifest, name] of [
  [sdkManifest, sdkName],
  [registryManifest, registryName],
]) {
  assert.equal(manifest.name, name);
  assert.equal(manifest.version, version);
  assert.equal(manifest.private, true);
  assert.equal(manifest.type, 'module');
}
assert.deepEqual(registryManifest.dependencies, { '@solana/kit': '8.7.0', [sdkName]: version });
assert(!sdkManifest.dependencies && !sdkManifest.optionalDependencies);
const targetId = hostTargetId();
assert.equal(targetId, 'linux-x64-gnu', 'M6.3 validation target is Linux x64 glibc');
const target = PLATFORM_TARGETS.find((item) => item.id === targetId);
const sdkFiles = sourceInventory(sdkDirectory, 'sdk');
const registryFiles = sourceInventory(registryDirectory, 'registry');
for (const [directory, files] of [
  [sdkDirectory, sdkFiles],
  [registryDirectory, registryFiles],
]) {
  for (const file of files) regular(join(directory, file));
  assert(regular(join(directory, 'LICENSE')).equals(regular(join(root, 'LICENSE'))));
}
const npmCli = process.env.npm_execpath;
assert(npmCli && resolve(npmCli) === npmCli, 'absolute npm_execpath required');
process.env.npm_config_offline = 'true';
process.env.npm_config_audit = 'false';
process.env.npm_config_fund = 'false';
process.env.npm_config_ignore_scripts = 'true';
mkdirSync(destination, { mode: 0o700 });
const staging = mkdtempSync(join(destination, '.staging-'));
const tarballs = join(staging, 'tarballs');
mkdirSync(tarballs);
function pack(directory, manifest, files) {
  const filename = npmTarballName(manifest.name, manifest.version);
  const stage = mkdtempSync(join(staging, 'pack-'));
  npm(['pack', '--pack-destination', stage], directory);
  assert.deepEqual(readdirSync(stage), [filename]);
  const source = join(stage, filename);
  const inventory = inspectArchive(source, directory, files);
  const name = filename.replace(/\.tgz$/, PRIVATE_TEST_SUFFIX);
  const path = join(tarballs, name);
  renameSync(source, path);
  return descriptor(manifest, path, inventory);
}
function descriptor(manifest, path, inventory) {
  const bytes = regular(path);
  return {
    name: manifest.name,
    version: manifest.version,
    file: path.split('/').at(-1),
    bytes: bytes.length,
    sha256: sha256(bytes),
    integrity: integrity(bytes),
    dependencies: manifest.dependencies ?? {},
    inventory,
  };
}
const sdk = packPrivateTestSdk({ sdkDirectory, destination: tarballs, npmCli });
assert.equal(sdk.manifest.channel, 'local');
assert.equal(sdk.manifest.targets.length, 1);
assert.equal(sdk.manifest.targets[0].id, targetId);
const sdkPackage = descriptor(
  sdkManifest,
  sdk.tarball,
  inspectArchive(sdk.tarball, sdkDirectory, sdkFiles),
);
const registryPackage = pack(registryDirectory, registryManifest, registryFiles);
const platform = createPlatformPackage({
  targetId,
  addon: join(sdkDirectory, 'native', 'solqrypt-node.linux-x64.node'),
  outDirectory: join(staging, 'platform'),
  manifestPath: join(sdkDirectory, 'native-integrity.json'),
});
assert.equal(platform.manifest.solqrypt.integrityChannel, 'local');
assert.equal(platform.manifest.name, target.packageName);
assert.equal(platform.manifest.version, version);
const nativePackage = pack(platform.directory, platform.manifest, [
  'package.json',
  'LICENSE',
  'README.md',
  ADDON_FILE,
]);
assert.equal(nativePackage.inventory[ADDON_FILE].sha256, sdk.manifest.targets[0].sha256);
assert.equal(nativePackage.inventory[ADDON_FILE].bytes, sdk.manifest.targets[0].size);
assert.equal(git(['write-tree']), tree);
git(['diff', '--exit-code', '--quiet']);
const manifest = {
  schema: 'solqrypt-private-developer-preview-v1',
  channel: 'private-test-local',
  source: { head: git(['rev-parse', 'HEAD']), tree, patchSha256, lockHash },
  tools: {
    node: process.version,
    npm: run(process.execPath, [npmCli, '--version']),
    rustc: run('rustc', ['--version']),
    cargo: run('cargo', ['--version']),
    wasmBindgen: run('wasm-bindgen', ['--version']),
  },
  target: targetId,
  nativeIntegrity: sdk.manifest,
  packages: [sdkPackage, registryPackage, nativePackage],
  expectedProductionClosure: closure,
};
// Publish to the fresh bundle directory only after every artifact has matched its inventory.
for (const entry of manifest.packages) {
  renameSync(join(tarballs, entry.file), join(destination, entry.file));
}
rmSync(staging, { recursive: true });
writeFileSync(
  join(destination, 'preview-manifest.json'),
  JSON.stringify(manifest, null, 2) + '\n',
  { flag: 'wx' },
);
console.log('PASS private preview bundle: 3 tarballs; 47 locked third-party packages');
console.log('Manifest SHA-256:', sha256(readFileSync(join(destination, 'preview-manifest.json'))));
