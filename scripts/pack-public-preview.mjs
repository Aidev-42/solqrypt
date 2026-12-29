// Offline public developer preview packaging. Never publish.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import {
  sdkDirectory,
  registryDirectory,
  sdkName,
  registryName,
  regular,
  json,
  run,
  npm,
  outsideRepo,
  sourceInventory,
  inspectArchive,
  sha256,
  integrity,
} from './developer-preview-common.mjs';

import {
  createPlatformPackage,
  PLATFORM_TARGETS,
  ADDON_FILE,
  hostTargetId,
} from './make-platform-package.mjs';

import { packageArtifactProblems } from './check-package-artifacts.mjs';
import { npmTarballName } from './private-test-pack.mjs';

export const VERSION = '0.1.0-preview.1';

export function optionalNativeDependencies() {
  return Object.fromEntries(PLATFORM_TARGETS.map((target) => [target.packageName, VERSION]));
}

export function assertPublicMetadata(manifest, name) {
  assert.equal(manifest.name, name);
  assert.equal(manifest.version, VERSION);
  assert.equal(manifest.private, false);
  assert.equal(manifest.license, 'MIT');

  assert.deepEqual(manifest.publishConfig, {
    access: 'public',
    tag: 'preview',
  });

  for (const hook of [
    'preinstall',
    'install',
    'postinstall',
    'prepublish',
    'prepare',
    'preprepare',
    'postprepare',
  ]) {
    assert(!Object.hasOwn(manifest.scripts ?? {}, hook), `unexpected hook: ${hook}`);
  }
}

export function previewSdkMetadata(manifest) {
  assertPublicMetadata(manifest, sdkName);
  assert(!Object.hasOwn(manifest, 'dependencies'));
  assert(!Object.hasOwn(manifest, 'optionalDependencies'));

  return {
    ...manifest,
    optionalDependencies: optionalNativeDependencies(),
  };
}

export function verifyExports(value, files) {
  if (typeof value === 'string') {
    assert(value.startsWith('./'), 'invalid export path');
    assert(files.includes(value.slice(2)), `missing export: ${value}`);
    return;
  }

  assert(value && typeof value === 'object' && !Array.isArray(value));

  for (const entry of Object.values(value)) {
    verifyExports(entry, files);
  }
}

function stagePackage(source, destination, files) {
  mkdirSync(destination, { recursive: true });

  for (const file of files) {
    const path = join(destination, file);
    const bytes = regular(join(source, file));

    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, bytes, { flag: 'wx' });
    chmodSync(path, 0o644);
  }
}

function normalizeFiles(directory, files) {
  for (const file of files) {
    const path = join(directory, file);
    const before = regular(path);

    chmodSync(path, 0o644);

    assert(regular(path).equals(before));
  }
}

function checkArchiveModes(tarball) {
  run('python3', [
    '-I',
    '-c',
    [
      'import sys, tarfile',
      'with tarfile.open(sys.argv[1], "r:gz") as archive:',
      '    for member in archive:',
      '        if not member.isfile() or member.mode != 0o644:',
      '            raise ValueError("unexpected archive member mode")',
    ].join('\n'),
    tarball,
  ]);
}

function packPackage(directory, tarballs, name, files) {
  const manifest = json(join(directory, 'package.json'));

  assertPublicMetadata(manifest, name);
  verifyExports(manifest.exports, files);
  normalizeFiles(directory, files);

  const filename = npmTarballName(name, VERSION);

  const reports = JSON.parse(npm(['pack', '--json', '--pack-destination', tarballs], directory));

  assert.equal(reports.length, 1);

  const report = reports[0];

  assert.equal(report.name, name);
  assert.equal(report.version, VERSION);
  assert.equal(report.filename, filename);
  assert.equal(report.entryCount, files.length);

  assert.deepEqual(report.files.map((file) => file.path).sort(), [...files].sort());

  const tarball = join(tarballs, filename);
  const bytes = regular(tarball);
  const inventory = inspectArchive(tarball, directory, files);

  checkArchiveModes(tarball);

  assert.equal(bytes.length, report.size);
  assert.equal(integrity(bytes), report.integrity);
  assert.equal(createHash('sha1').update(bytes).digest('hex'), report.shasum);

  const descriptor = {
    name,
    version: VERSION,
    filename,
    bytes: bytes.length,
    files: files.length,
    sha256: sha256(bytes),
    integrity: integrity(bytes),
    inventory,
  };

  console.log(`PASS ${name}: ${descriptor.sha256}`);

  return descriptor;
}

export function packPublicPreview(inputs, destinationArg) {
  assert.equal(hostTargetId(), 'linux-x64-gnu');

  const destination = outsideRepo(destinationArg);

  const sdkManifest = json(join(sdkDirectory, 'package.json'));
  const registryManifest = json(join(registryDirectory, 'package.json'));

  const previewManifest = previewSdkMetadata(sdkManifest);

  assertPublicMetadata(registryManifest, registryName);

  assert.deepEqual(registryManifest.dependencies, {
    '@solana/kit': '8.7.0',
    [sdkName]: VERSION,
  });

  assert(!Object.hasOwn(registryManifest, 'optionalDependencies'));

  const sdkProblems = packageArtifactProblems(sdkDirectory);

  assert.equal(sdkProblems.length, 0, sdkProblems.join('; '));

  const sdkFiles = sourceInventory(sdkDirectory, 'sdk');
  const registryFiles = sourceInventory(registryDirectory, 'registry');

  const manifestPath = join(sdkDirectory, 'native-integrity.json');

  // Reserve a fresh output directory. Never replace an existing bundle.
  mkdirSync(destination, { mode: 0o700 });

  const previousUmask = process.umask(0o022);
  let complete = false;

  try {
    const staging = mkdtempSync(join(destination, '.staging-'));
    const tarballs = join(staging, 'tarballs');

    mkdirSync(tarballs);

    const sdkStage = join(staging, 'sdk');
    const registryStage = join(staging, 'registry');
    const platformStage = join(staging, 'platforms');

    stagePackage(sdkDirectory, sdkStage, sdkFiles);
    stagePackage(registryDirectory, registryStage, registryFiles);

    writeFileSync(join(sdkStage, 'package.json'), JSON.stringify(previewManifest, null, 2) + '\n');

    const stagedProblems = packageArtifactProblems(sdkStage);

    assert.equal(stagedProblems.length, 0, stagedProblems.join('; '));

    const packages = [];

    for (const target of PLATFORM_TARGETS) {
      const platform = createPlatformPackage({
        targetId: target.id,
        addon: join(inputs, `${target.id}.node`),
        outDirectory: platformStage,
        manifestPath,
        release: true,
        publicPreview: true,
      });

      packages.push(
        packPackage(platform.directory, tarballs, target.packageName, [
          'LICENSE',
          'README.md',
          'package.json',
          ADDON_FILE,
        ]),
      );
    }

    packages.push(packPackage(sdkStage, tarballs, sdkName, sdkFiles));
    packages.push(packPackage(registryStage, tarballs, registryName, registryFiles));

    assert.equal(packages.length, 4);

    const bundle = {
      schema: 'solqrypt-public-preview-bundle-v1',
      version: VERSION,
      channel: 'preview',
      nativeIntegritySha256: sha256(regular(manifestPath)),
      node: process.version,
      packages,
      publicationAuthorized: false,
      holdDevnet: true,
    };

    renameSync(tarballs, join(destination, 'tarballs'));

    rmSync(staging, { recursive: true });

    writeFileSync(
      join(destination, 'preview-manifest.json'),
      JSON.stringify(bundle, null, 2) + '\n',
      { flag: 'wx' },
    );

    complete = true;

    console.log('PASS: four verified public preview tarballs');
    console.log('NO PUBLICATION');
    console.log('HOLD DEVNET ACTIVE');

    return bundle;
  } finally {
    process.umask(previousUmask);

    if (!complete) {
      rmSync(destination, { recursive: true, force: true });
    }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [inputs, destination, ...rest] = process.argv.slice(2);

    assert(
      inputs && destination && rest.length === 0,
      'usage: npm run pack:public-preview -- INPUTS_DIRECTORY OUTPUT_DIRECTORY',
    );

    packPublicPreview(resolve(inputs), resolve(destination));
  } catch (error) {
    console.error(`FAIL: ${error.message}`);
    process.exitCode = 1;
  }
}
