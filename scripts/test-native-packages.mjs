#!/usr/bin/env node
// Tests the native backend the way a consumer receives it: from tarballs.
//
//   1. generate the platform package of this host from the addon built by `npm run build:node`,
//      authorized by the local integrity manifest that the build wrote
//      (sdk/typescript/native-integrity.json), and check its content and metadata; check that the
//      generator refuses the local manifest for release packaging, a modified addon and a target
//      the manifest does not pin, without leaving a package directory;
//   2. pack the platform package (`npm pack`) and the SDK as a private test package
//      (scripts/private-test-pack.mjs: the local manifest, verified inside the tarball);
//   3. install both tarballs into an empty project (no network, no scripts) and load the
//      native backend WITHOUT an explicit path: ML-DSA-65 key generation, signing and
//      verification, and a check that the addon that was loaded lives in the platform package;
//   4. install only the SDK tarball: loading must fail with RUNTIME_UNAVAILABLE and must not
//      fall back to WebAssembly;
//   5. an explicit `addonPath` still wins and is never mixed with other locations;
//   6. a platform package whose metadata does not match the host is refused;
//   7. a platform package whose version differs from the SDK version is refused, whether the
//      package version or the SDK version recorded in its marker was altered;
//   8. a relative `addonPath` is resolved against the working directory, a missing one is
//      reported with its resolved absolute path, and an empty one is rejected;
//   9. verified loading (phase 3): an installed addon modified at the same size, and a platform
//      package whose addonSha256 disagrees with the SDK manifest, are refused and never loaded;
//      on Windows a DLL inside the platform package is refused; a verified addon that reports
//      another version is refused after loading; worker threads verify and load the addon;
//      a platform package without package.json is refused, not treated as absent (P3-F01); on
//      Windows a platform package without LICENSE is refused (P3-F02).
//
// Prerequisites: `npm run build`, `npm run build:wasm`, `npm run build:node` (which also writes the
// local integrity manifest).
// Nothing is written to the repository: everything happens in a temporary directory.
// Supported hosts: linux-x64 with glibc, win32-x64. Other hosts report FAIL.
//
// Usage: node scripts/test-native-packages.mjs      (run it through `npm run test:native-packages`)

import { execFileSync, spawnSync } from 'node:child_process';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  ADDON_FILE,
  PLATFORM_TARGETS,
  createPlatformPackage,
  hostTargetId,
} from './make-platform-package.mjs';
import { measureArtifact, readManifestFile, validateManifestBytes } from './native-manifest.mjs';
import { packPrivateTestSdk } from './private-test-pack.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const sdk = join(root, 'sdk', 'typescript');

const results = [];
function record(name, ok, detail = '') {
  results.push({ name, ok });
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail === '' ? '' : `: ${detail}`}`);
}
let workspace;
function finish() {
  if (workspace !== undefined) {
    rmSync(workspace, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  }
  const failed = results.filter((result) => !result.ok).length;
  console.log(
    `Native package results: ${String(results.length - failed)} passed, ${String(failed)} failed`,
  );
  process.exit(failed === 0 ? 0 : 1);
}
function stop(message) {
  console.error(`FAIL: ${message}`);
  results.push({ name: message, ok: false });
  finish();
}

// npm is run as `node <npm-cli.js>`: the `npm` command is a shim that cannot be spawned
// without a shell on Windows.
const npmCli = process.env.npm_execpath;
if (npmCli === undefined || npmCli === '') {
  stop(
    'cannot locate the npm CLI: npm_execpath is not set. Run this script through npm ' +
      '(`npm run test:native-packages`) or set npm_execpath to the absolute path of npm-cli.js.',
  );
}
if (!existsSync(npmCli)) {
  stop(`cannot locate the npm CLI: npm_execpath points to "${npmCli}", which does not exist.`);
}
const npm = (args, options) =>
  spawnSync(process.execPath, [npmCli, ...args], { encoding: 'utf8', ...options });

let targetId;
try {
  targetId = hostTargetId();
} catch (error) {
  stop(error instanceof Error ? error.message : String(error));
}
const target = PLATFORM_TARGETS.find((candidate) => candidate.id === targetId);
const addon = join(sdk, 'native', `solqrypt-node.${process.platform}-${process.arch}.node`);
if (!existsSync(addon)) {
  stop(`the addon was not built: ${addon} (run \`npm run build:node\`)`);
}
const sdkManifestPath = join(sdk, 'native-integrity.json');
if (!existsSync(sdkManifestPath)) {
  stop(`the local integrity manifest is missing: ${sdkManifestPath} (run \`npm run build:node\`)`);
}
const sdkVersion = JSON.parse(readFileSync(join(sdk, 'package.json'), 'utf8')).version;
const integrity = validateManifestBytes(readManifestFile(sdkManifestPath), {
  sdkVersion,
  channel: 'local',
});
if (!integrity.ok) {
  stop(`${sdkManifestPath} is not a usable local manifest: ${integrity.problem}`);
}
const pinned = integrity.manifest.targets[0];

workspace = mkdtempSync(join(tmpdir(), 'solqrypt-native-'));
const lines = (text) => text.split(/\r?\n/).filter((line) => line !== '');

// 1. Generate and check the platform package.
const packages = join(workspace, 'packages');
const { directory, manifest } = createPlatformPackage({
  targetId,
  addon,
  outDirectory: packages,
  manifestPath: sdkManifestPath,
});
const measuredAddon = measureArtifact(addon);
record(
  `the local manifest pins this host's target (${targetId}) and the built addon`,
  integrity.manifest.targets.length === 1 &&
    pinned.id === targetId &&
    pinned.size === measuredAddon.size &&
    pinned.sha256 === measuredAddon.sha256,
  `${pinned.id} ${String(pinned.size)} bytes ${pinned.sha256}`,
);
record(
  'the platform package is marked as a private test package of a local build',
  manifest.solqrypt.integrityChannel === 'local' &&
    manifest.solqrypt.addonSha256 === pinned.sha256 &&
    readFileSync(join(directory, 'README.md'), 'utf8').includes('Private test package') &&
    measureArtifact(join(directory, ADDON_FILE)).sha256 === pinned.sha256,
);

// Integrity gates of the generator: each refusal leaves no package directory behind.
function refusal(label, options) {
  const out = join(workspace, `refused-${label}`);
  let error;
  try {
    createPlatformPackage({ outDirectory: out, ...options });
  } catch (caught) {
    error = caught instanceof Error ? caught.message : String(caught);
  }
  const left = existsSync(out) ? readdirSync(out) : [];
  return { error, left };
}
const releaseRefusal = refusal('release', {
  targetId,
  addon,
  manifestPath: sdkManifestPath,
  release: true,
});
record(
  'release packaging refuses the local manifest and writes no package',
  releaseRefusal.error?.includes('channel is local, but release is required') === true &&
    releaseRefusal.left.length === 0,
  releaseRefusal.error ?? 'accepted',
);
const modifiedAddon = join(workspace, `modified-${ADDON_FILE}`);
copyFileSync(addon, modifiedAddon);
{
  const bytes = readFileSync(modifiedAddon);
  bytes[bytes.length - 1] ^= 0x01;
  writeFileSync(modifiedAddon, bytes);
}
const modifiedRefusal = refusal('modified', {
  targetId,
  addon: modifiedAddon,
  manifestPath: sdkManifestPath,
});
record(
  'a modified copy of the addon is refused before a package is written',
  modifiedRefusal.error?.includes('does not match the local manifest entry') === true &&
    modifiedRefusal.left.length === 0,
  modifiedRefusal.error ?? 'accepted',
);
const otherTarget = PLATFORM_TARGETS.find((candidate) => candidate.id !== targetId);
const otherAddon = join(workspace, `other-${ADDON_FILE}`);
writeFileSync(otherAddon, Buffer.concat([otherTarget.magic, Buffer.from(' synthetic fixture')]));
const otherRefusal = refusal('other-target', {
  targetId: otherTarget.id,
  addon: otherAddon,
  manifestPath: sdkManifestPath,
});
record(
  `a target the local manifest does not pin (${otherTarget.id}) is refused`,
  otherRefusal.error?.includes(`has no entry for target ${otherTarget.id}`) === true &&
    otherRefusal.left.length === 0,
  otherRefusal.error ?? 'accepted',
);
record(
  `platform package ${manifest.name} identifies ${target.platform} and ${target.arch}`,
  manifest.name === target.packageName &&
    manifest.os.length === 1 &&
    manifest.os[0] === target.platform &&
    manifest.cpu.length === 1 &&
    manifest.cpu[0] === target.arch &&
    manifest.solqrypt.platform === target.platform &&
    manifest.solqrypt.arch === target.arch,
  `os=${manifest.os.join()} cpu=${manifest.cpu.join()}`,
);
record(
  'platform package is private, MIT, without install scripts, dependencies or a libc field',
  manifest.private === true &&
    manifest.license === 'MIT' &&
    [
      'scripts',
      'dependencies',
      'optionalDependencies',
      'peerDependencies',
      'bin',
      'main',
      'libc',
    ].every((field) => !(field in manifest)),
);

// 2. Pack both.
function pack(source, destination) {
  mkdirSync(destination, { recursive: true });
  const result = npm(['pack', '--pack-destination', destination], { cwd: source });
  if (result.status !== 0) {
    stop(
      `npm pack failed in ${source}: ${result.stderr.trim().split(/\r?\n/).slice(0, 3).join(' | ')}`,
    );
  }
  const files = readdirSync(destination).filter((name) => name.endsWith('.tgz'));
  return join(destination, files[0] ?? 'missing.tgz');
}
const platformTarball = pack(directory, join(workspace, 'tarballs', 'platform'));
const sdkTarballDirectory = join(workspace, 'tarballs', 'sdk');
mkdirSync(sdkTarballDirectory, { recursive: true });
let sdkTarball;
try {
  sdkTarball = packPrivateTestSdk({
    sdkDirectory: sdk,
    destination: sdkTarballDirectory,
    npmCli,
  }).tarball;
} catch (error) {
  stop(`private test packing failed: ${error instanceof Error ? error.message : String(error)}`);
}

const listing = lines(execFileSync('tar', ['-tzf', platformTarball], { encoding: 'utf8' })).map(
  (line) => line.replace(/^package\//, ''),
);
record(
  'platform tarball contains exactly package.json, LICENSE, README.md and the addon',
  JSON.stringify([...listing].sort()) ===
    JSON.stringify(['LICENSE', 'README.md', ADDON_FILE, 'package.json'].sort()),
  listing.join(', '),
);

// Installs the given tarballs into a new, empty consumer project.
function consumer(name, tarballs) {
  const directoryPath = join(workspace, name);
  mkdirSync(directoryPath);
  writeFileSync(
    join(directoryPath, 'package.json'),
    JSON.stringify({ name, private: true, type: 'module' }),
  );
  const install = npm(
    ['install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund', ...tarballs],
    { cwd: directoryPath },
  );
  return {
    directory: directoryPath,
    installed: install.status === 0,
    error: install.stderr.trim(),
  };
}
function run(directoryPath, source) {
  writeFileSync(join(directoryPath, 'run.mjs'), source);
  return spawnSync(process.execPath, ['run.mjs'], { cwd: directoryPath, encoding: 'utf8' });
}
function report(result) {
  try {
    return JSON.parse(result.stdout);
  } catch {
    return undefined;
  }
}

// 3. SDK + platform package: automatic resolution.
const full = consumer('consumer-full', [sdkTarball, platformTarball]);
record(
  'SDK and platform tarballs install together without network access',
  full.installed,
  full.error,
);
if (!full.installed) {
  finish();
}
const installedSdk = join(full.directory, 'node_modules', '@solqrypt', 'sdk');
const installedPackage = join(full.directory, 'node_modules', ...target.packageName.split('/'));
record(
  'the installed SDK has no native directory of its own (the addon can only come from the platform package)',
  !existsSync(join(installedSdk, 'native')),
);
record(
  'the installed SDK carries the local integrity manifest, which pins the installed platform addon',
  readFileSync(join(installedSdk, 'native-integrity.json')).equals(readFileSync(sdkManifestPath)) &&
    measureArtifact(join(installedPackage, ADDON_FILE)).sha256 === pinned.sha256,
);
const installedManifest = JSON.parse(readFileSync(join(installedSdk, 'package.json'), 'utf8'));
record(
  'the installed SDK has no optionalDependencies or install scripts and stays private',
  installedManifest.optionalDependencies === undefined &&
    installedManifest.postinstall === undefined &&
    installedManifest.scripts?.install === undefined &&
    installedManifest.scripts?.postinstall === undefined &&
    installedManifest.private === true,
);

const loadSource = `
import { loadNodeBackend } from '@solqrypt/sdk/node';
const backend = await loadNodeBackend();
const scheme = await backend.signatureScheme('ML-DSA-65');
const pair = await scheme.generateKeyPair();
const message = new TextEncoder().encode('native platform package');
const signature = await scheme.sign(pair.privateKey, message);
await scheme.verify(pair.publicKey, message, signature);
let rejected = false;
try {
  await scheme.verify(pair.publicKey, new TextEncoder().encode('other'), signature);
} catch (error) {
  rejected = error.code === 'VERIFICATION_FAILED';
}
pair.privateKey.destroy();
const loaded = (process.report.getReport().sharedObjects ?? []).filter((path) => path.endsWith('.node'));
console.log(JSON.stringify({ runtime: backend.runtime, signature: signature.length, publicKey: pair.publicKey.bytes.length, rejected, loaded }));
`;
const loadResult = run(full.directory, loadSource);
const loadReport = report(loadResult);
record(
  'Node.js: loadNodeBackend() without a path uses the native backend and ML-DSA-65 signs and verifies',
  loadResult.status === 0 &&
    loadReport?.runtime === 'node-native' &&
    loadReport.signature === 3309 &&
    loadReport.publicKey === 1952 &&
    loadReport.rejected === true,
  loadResult.status === 0
    ? `runtime=${loadReport?.runtime}`
    : loadResult.stderr.trim().split(/\r?\n/).slice(0, 3).join(' | '),
);
// The Windows runner can use a short (8.3) TEMP path while Node reports the long
// path with an extended-length prefix. Resolve both names before comparing.
const canonicalAddonPath = (path) => {
  const resolved = realpathSync.native(path);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
};
const expectedAddon = canonicalAddonPath(join(installedPackage, ADDON_FILE));
const loadedAddons = (loadReport?.loaded ?? []).map(canonicalAddonPath);
record(
  'the addon that was loaded is the one inside the installed platform package',
  loadedAddons.includes(expectedAddon),
  `expected ${expectedAddon}, loaded ${loadedAddons.join(', ')}`,
);

// 4. SDK only: unavailable, no fallback.
const bare = consumer('consumer-bare', [sdkTarball]);
record('SDK tarball alone installs', bare.installed, bare.error);
const bareResult = run(
  bare.directory,
  `
import { loadNodeBackend } from '@solqrypt/sdk/node';
try {
  await loadNodeBackend();
  console.log(JSON.stringify({ loaded: true }));
} catch (error) {
  console.log(JSON.stringify({ loaded: false, code: error.code, message: error.message }));
}
`,
);
const bareReport = report(bareResult);
record(
  'without the platform package loadNodeBackend() rejects with RUNTIME_UNAVAILABLE and names the package',
  bareReport?.loaded === false &&
    bareReport.code === 'RUNTIME_UNAVAILABLE' &&
    bareReport.message.includes(target.packageName),
  bareReport?.message ?? bareResult.stderr.trim(),
);

// 5. Explicit addonPath.
const explicitResult = run(
  full.directory,
  `
import { loadNodeBackend } from '@solqrypt/sdk/node';
const good = await loadNodeBackend({ addonPath: ${JSON.stringify(join(installedPackage, ADDON_FILE))} });
let missing = 'loaded';
try {
  await loadNodeBackend({ addonPath: ${JSON.stringify(join(full.directory, 'nonexistent.node'))} });
} catch (error) {
  missing = error.code;
}
console.log(JSON.stringify({ runtime: good.runtime, missing }));
`,
);
const explicitReport = report(explicitResult);
record(
  'an explicit addonPath is honoured, and a wrong one fails instead of using the platform package',
  explicitReport?.runtime === 'node-native' && explicitReport.missing === 'RUNTIME_UNAVAILABLE',
  explicitResult.status === 0
    ? ''
    : explicitResult.stderr.trim().split(/\r?\n/).slice(0, 3).join(' | '),
);

// 6. A platform package whose metadata does not match this host is refused.
const tampered = consumer('consumer-tampered', [sdkTarball, platformTarball]);
const tamperedManifestPath = join(
  tampered.directory,
  'node_modules',
  ...target.packageName.split('/'),
  'package.json',
);
const tamperedManifest = JSON.parse(readFileSync(tamperedManifestPath, 'utf8'));
tamperedManifest.cpu = ['arm64'];
writeFileSync(tamperedManifestPath, JSON.stringify(tamperedManifest));
const tamperedResult = run(
  tampered.directory,
  `
import { loadNodeBackend } from '@solqrypt/sdk/node';
try {
  await loadNodeBackend();
  console.log(JSON.stringify({ loaded: true }));
} catch (error) {
  console.log(JSON.stringify({ loaded: false, code: error.code, message: error.message }));
}
`,
);
const tamperedReport = report(tamperedResult);
record(
  'a platform package with mismatched metadata is refused with RUNTIME_UNAVAILABLE',
  tamperedReport?.loaded === false &&
    tamperedReport.code === 'RUNTIME_UNAVAILABLE' &&
    tamperedReport.message.includes('unusable'),
  tamperedReport?.message ?? tamperedResult.stderr.trim(),
);

// 7. A platform package of another version than the SDK is refused.
const FAILURE_SOURCE = `
import { loadNodeBackend } from '@solqrypt/sdk/node';
try {
  await loadNodeBackend();
  console.log(JSON.stringify({ loaded: true }));
} catch (error) {
  console.log(JSON.stringify({ loaded: false, code: error.code, message: error.message }));
}
`;
function versionMismatchCase(label, mutate) {
  const name = `consumer-version-${label.replaceAll(' ', '-')}`;
  const broken = consumer(name, [sdkTarball, platformTarball]);
  const manifestPath = join(
    broken.directory,
    'node_modules',
    ...target.packageName.split('/'),
    'package.json',
  );
  const changed = JSON.parse(readFileSync(manifestPath, 'utf8'));
  mutate(changed);
  writeFileSync(manifestPath, JSON.stringify(changed));
  const result = run(broken.directory, FAILURE_SOURCE);
  const outcome = report(result);
  record(
    `a platform package with ${label} is refused with RUNTIME_UNAVAILABLE`,
    outcome?.loaded === false &&
      outcome.code === 'RUNTIME_UNAVAILABLE' &&
      outcome.message.includes('unusable') &&
      outcome.message.includes('version'),
    outcome?.message ?? result.stderr.trim(),
  );
}
versionMismatchCase('another package version', (changed) => {
  changed.version = '9.9.9';
});
versionMismatchCase('another SDK version in its marker', (changed) => {
  changed.solqrypt.sdkVersion = '9.9.9';
});

// 8. Relative and invalid explicit paths.
const addonInPackage = join(installedPackage, ADDON_FILE);
const relativeAddon = relative(full.directory, addonInPackage);
const relativeResult = run(
  full.directory,
  `
import { resolve } from 'node:path';
import { loadNodeBackend } from '@solqrypt/sdk/node';
const good = await loadNodeBackend({ addonPath: ${JSON.stringify(relativeAddon)} });
const scheme = await good.signatureScheme('ML-DSA-65');
const pair = await scheme.generateKeyPair();
pair.privateKey.destroy();
let missing;
const missingRelative = './does-not-exist.node';
try {
  await loadNodeBackend({ addonPath: missingRelative });
} catch (error) {
  missing = { code: error.code, message: error.message };
}
let empty;
try {
  await loadNodeBackend({ addonPath: '' });
} catch (error) {
  empty = { code: error.code, message: error.message };
}
console.log(JSON.stringify({ runtime: good.runtime, missing, empty, expected: resolve(missingRelative) }));
`,
);
const relativeReport = report(relativeResult);
record(
  'a relative addonPath is resolved against the working directory and loads the addon',
  relativeResult.status === 0 && relativeReport?.runtime === 'node-native',
  relativeResult.status === 0
    ? `addonPath=${relativeAddon}`
    : relativeResult.stderr.trim().split(/\r?\n/).slice(0, 3).join(' | '),
);
record(
  'a missing relative addonPath is reported with its resolved absolute path',
  relativeReport?.missing?.code === 'RUNTIME_UNAVAILABLE' &&
    typeof relativeReport.expected === 'string' &&
    relativeReport.missing.message.includes(relativeReport.expected),
  relativeReport?.missing?.message ?? '',
);
record(
  'an empty addonPath is rejected with RUNTIME_UNAVAILABLE',
  relativeReport?.empty?.code === 'RUNTIME_UNAVAILABLE' &&
    relativeReport.empty.message.includes('non-empty'),
  relativeReport?.empty?.message ?? '',
);

// 9. Verified loading (milestone M4.2.1b phase 3): the installed SDK's manifest decides.
const VERIFY_SOURCE = (options) => `
import { loadNodeBackend } from '@solqrypt/sdk/node';
try {
  await loadNodeBackend(${options});
  console.log(JSON.stringify({ loaded: true }));
} catch (error) {
  const shared = (process.report.getReport().sharedObjects ?? []).filter((path) => path.endsWith('.node'));
  console.log(JSON.stringify({ loaded: false, code: error.code, message: error.message, shared }));
}
`;
function installedCase(name) {
  const project = consumer(name, [sdkTarball, platformTarball]);
  return {
    directory: project.directory,
    sdk: join(project.directory, 'node_modules', '@solqrypt', 'sdk'),
    platform: join(project.directory, 'node_modules', ...target.packageName.split('/')),
  };
}

const tamperedAddon = installedCase('consumer-tampered-addon');
{
  const file = join(tamperedAddon.platform, ADDON_FILE);
  const bytes = readFileSync(file);
  bytes[bytes.length - 1] ^= 0x01;
  writeFileSync(file, bytes);
}
const tamperedAddonReport = report(run(tamperedAddon.directory, VERIFY_SOURCE('')));
record(
  'an installed addon modified at the same size is refused with RUNTIME_UNAVAILABLE and never loaded',
  tamperedAddonReport?.loaded === false &&
    tamperedAddonReport.code === 'RUNTIME_UNAVAILABLE' &&
    tamperedAddonReport.message.includes('does not match the local manifest') &&
    tamperedAddonReport.shared.length === 0,
  tamperedAddonReport?.message ?? '',
);

const inconsistent = installedCase('consumer-inconsistent-sha');
{
  const manifestPath = join(inconsistent.platform, 'package.json');
  const changed = JSON.parse(readFileSync(manifestPath, 'utf8'));
  changed.solqrypt.addonSha256 = 'f'.repeat(64);
  writeFileSync(manifestPath, JSON.stringify(changed));
}
const inconsistentReport = report(run(inconsistent.directory, VERIFY_SOURCE('')));
record(
  'a platform package whose addonSha256 differs from the SDK manifest is refused (D6)',
  inconsistentReport?.loaded === false &&
    inconsistentReport.message.includes('its addonSha256 does not equal') &&
    inconsistentReport.shared.length === 0,
  inconsistentReport?.message ?? '',
);

const extraDll = installedCase('consumer-extra-dll');
writeFileSync(join(extraDll.platform, 'VCRUNTIME140.dll'), 'not a real DLL');
const extraDllReport = report(run(extraDll.directory, VERIFY_SOURCE('')));
if (process.platform === 'win32') {
  record(
    'Windows: a DLL inside the installed platform package is refused before loading (D5)',
    extraDllReport?.loaded === false &&
      extraDllReport.message.includes('it contains VCRUNTIME140.dll') &&
      extraDllReport.shared.length === 0,
    extraDllReport?.message ?? '',
  );
} else {
  record(
    'Linux: the Windows directory rule does not apply; the verified addon loads',
    extraDllReport?.loaded === true,
    extraDllReport?.message ?? '',
  );
}

// P3-F01: an installed platform package directory without package.json is present but
// incomplete. It is refused; it is never treated as absent.
const noManifest = installedCase('consumer-incomplete-package');
rmSync(join(noManifest.platform, 'package.json'));
const noManifestReport = report(run(noManifest.directory, VERIFY_SOURCE('')));
record(
  'an installed platform package without package.json is refused as unusable, not treated as absent',
  noManifestReport?.loaded === false &&
    noManifestReport.code === 'RUNTIME_UNAVAILABLE' &&
    noManifestReport.message.includes('is installed but unusable') &&
    noManifestReport.message.includes('exists but has no package.json') &&
    noManifestReport.shared.length === 0,
  noManifestReport?.message ?? '',
);

// P3-F02: on Windows an installed platform package must contain exactly its four files.
const noLicense = installedCase('consumer-without-license');
rmSync(join(noLicense.platform, 'LICENSE'));
const noLicenseReport = report(run(noLicense.directory, VERIFY_SOURCE('')));
if (process.platform === 'win32') {
  record(
    'Windows: an installed platform package without LICENSE is refused before loading (D5)',
    noLicenseReport?.loaded === false &&
      noLicenseReport.message.includes('it lacks LICENSE') &&
      noLicenseReport.shared.length === 0,
    noLicenseReport?.message ?? '',
  );
} else {
  record(
    'Linux: the Windows file-set rule does not apply; the verified addon loads without LICENSE',
    noLicenseReport?.loaded === true,
    noLicenseReport?.message ?? '',
  );
}

// A genuine, verified addon that reports another version is refused after loading: the installed
// SDK claims version 9.9.9 and its (canonical) manifest pins the genuine addon for that version.
const mismatch = installedCase('consumer-version-after-load');
{
  const sdkManifestPath = join(mismatch.sdk, 'package.json');
  const sdkPackage = JSON.parse(readFileSync(sdkManifestPath, 'utf8'));
  sdkPackage.version = '9.9.9';
  writeFileSync(sdkManifestPath, JSON.stringify(sdkPackage, null, 2));
  const integrityPath = join(mismatch.sdk, 'native-integrity.json');
  writeFileSync(
    integrityPath,
    readFileSync(integrityPath, 'utf8').replace(
      `"sdkVersion": "${sdkVersion}"`,
      '"sdkVersion": "9.9.9"',
    ),
  );
}
const mismatchReport = report(
  run(
    mismatch.directory,
    VERIFY_SOURCE(`{ addonPath: ${JSON.stringify(join(mismatch.platform, ADDON_FILE))} }`),
  ),
);
record(
  'a verified addon that reports another version than the SDK is refused after loading',
  mismatchReport?.loaded === false &&
    mismatchReport.code === 'RUNTIME_UNAVAILABLE' &&
    mismatchReport.message.includes(
      `the native addon is version ${sdkVersion}, but this SDK is version 9.9.9`,
    ),
  mismatchReport?.message ?? '',
);

// Worker threads: each has its own module cache and verifies and loads for itself.
writeFileSync(
  join(full.directory, 'worker.mjs'),
  `
import { parentPort } from 'node:worker_threads';
import { loadNodeBackend } from '@solqrypt/sdk/node';
const backend = await loadNodeBackend();
const scheme = await backend.signatureScheme('ML-DSA-65');
const pair = await scheme.generateKeyPair();
const message = new TextEncoder().encode('worker');
const signature = await scheme.sign(pair.privateKey, message);
await scheme.verify(pair.publicKey, message, signature);
pair.privateKey.destroy();
parentPort.postMessage(backend.runtime);
`,
);
const workerResult = run(
  full.directory,
  `
import { Worker } from 'node:worker_threads';
import { loadNodeBackend } from '@solqrypt/sdk/node';
const main = await loadNodeBackend();
const runtimes = await Promise.all([0, 1, 2].map(() => new Promise((resolve, reject) => {
  const worker = new Worker(new URL('./worker.mjs', import.meta.url));
  worker.once('message', resolve);
  worker.once('error', reject);
})));
console.log(JSON.stringify({ main: main.runtime, runtimes }));
`,
);
const workerReport = report(workerResult);
record(
  'the verified addon loads in the main thread and in three worker threads, which sign and verify',
  workerResult.status === 0 &&
    workerReport?.main === 'node-native' &&
    workerReport.runtimes.length === 3 &&
    workerReport.runtimes.every((runtime) => runtime === 'node-native'),
  workerResult.status === 0
    ? ''
    : workerResult.stderr.trim().split(/\r?\n/).slice(0, 3).join(' | '),
);

finish();
