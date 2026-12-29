#!/usr/bin/env node
// Generates the directory of one platform-specific native package for the SDK:
//
//   node scripts/make-platform-package.mjs --addon <file.node> --manifest <native-integrity.json>
//                                          --out <directory> [--target <name>] [--release]
//   node scripts/make-platform-package.mjs --list-targets
//
// The package contains only the compiled addon, a package.json that identifies the platform,
// the MIT LICENSE and a README. Packages are private by default; an explicit public preview
// requires release integrity. Nothing here publishes a package. The addon is built
// by `npm run build:node` (or by the release build) and is never compiled by this script or by a
// consumer.
//
// Targets: linux-x64-gnu (glibc) and win32-x64-msvc. The default target is the one that
// matches the current host; on Linux the C library is detected explicitly (glibc or musl) and
// musl is refused. The generated manifest has `os` and `cpu` but no `libc` field.
//
// Integrity (milestone M4.2.1b phase 2)
// -------------------------------------
// The addon is authorized only by the SDK's integrity manifest (`--manifest`, normally
// sdk/typescript/native-integrity.json), never by its own checksum:
//
//   1. the manifest is read with a bounded read and must be valid and canonical, for the exact
//      SDK version in sdk/typescript/package.json (scripts/native-manifest.mjs,
//      validateManifestBytes); with --release its channel must be `release`, which also means it
//      pins every supported target;
//   2. it must have an entry for the requested target;
//   3. the addon is measured once with the generator's descriptor-based stable reads (a FIFO, a
//      directory or another special file is rejected without blocking; size bounded; two reads must
//      agree); its leading bytes must be the target's binary signature, and its size and SHA-256
//      must equal the entry, before anything is written;
//   4. the package is assembled in a temporary directory next to the output, the addon is copied
//      with the descriptor-based copy (copyRegularFile: non-blocking, bounded, no overwrite), the
//      copied addon is measured again and must still equal the entry, and only then is the temporary directory
//      renamed to the package directory. On any failure the temporary directory is removed, so no
//      complete-looking package is left behind.
//
// With --release, a Windows (PE) addon must also import exactly the approved DLLs
// (scripts/pe-imports.mjs, milestone M4.2.1b phase 3), checked on the copied bytes before the
// package directory is published.
//
// The `solqrypt.addonSha256` field is copied from the manifest entry. It is a secondary
// consistency value for the loader (design decision D6): it can cause a rejection, never an
// authorization. `solqrypt.integrityChannel` records the manifest channel; a package made from a
// `local` manifest is a private test package (its README says so), never a release package. This
// script never writes, repairs or regenerates a manifest.

import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  rmdirSync,
  writeFileSync,
} from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  copyRegularFile,
  measureArtifact,
  readArtifactBytes,
  nodeFileIo,
  readManifestFile,
  readSdkVersion,
  validateManifestBytes,
} from './native-manifest.mjs';
import { ADDON_FILE, PLATFORM_TARGETS, hostTargetId } from './native-targets.mjs';
import { requireApprovedImports } from './pe-imports.mjs';

export { ADDON_FILE, PLATFORM_TARGETS, hostTargetId };

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/**
 * Reads and validates the SDK integrity manifest. Returns the parsed manifest and its entry for
 * `targetId`. Throws with an explanation otherwise.
 */
export function approvedEntry({ manifestPath, targetId, sdkVersion, release, io = nodeFileIo }) {
  if (manifestPath === undefined) {
    throw new Error(
      'a trusted SDK integrity manifest is required (--manifest <native-integrity.json>); the ' +
        "platform package's own checksum never authorizes an addon",
    );
  }
  let bytes;
  try {
    bytes = readManifestFile(manifestPath, { io });
  } catch (error) {
    throw new Error(
      `cannot use the integrity manifest: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
  const validation = validateManifestBytes(bytes, {
    sdkVersion,
    channel: release ? 'release' : undefined,
  });
  if (!validation.ok) {
    throw new Error(
      `${manifestPath} is not a usable integrity manifest for SDK ${sdkVersion}` +
        `${release ? ' release packaging' : ''}: ${validation.problem}`,
    );
  }
  const entry = validation.manifest.targets.find((candidate) => candidate.id === targetId);
  if (entry === undefined) {
    throw new Error(
      `${manifestPath} (channel ${validation.manifest.channel}) has no entry for target ${targetId}`,
    );
  }
  return { manifest: validation.manifest, entry };
}

function measurementProblem(measured, entry) {
  if (measured.size !== entry.size) {
    return `size ${String(measured.size)} bytes, the manifest pins ${String(entry.size)}`;
  }
  if (measured.sha256 !== entry.sha256) {
    return `SHA-256 ${measured.sha256}, the manifest pins ${entry.sha256}`;
  }
  return undefined;
}

const defaultPackageFs = {
  // The addon is copied with the descriptor-based copy: non-blocking open, regular-file and size
  // checks on the descriptor, bounded reads, no overwrite.
  copyArtifact: (source, destination, options) => copyRegularFile(source, destination, options),
  mkdirSync,
  mkdtempSync,
  renameSync,
  rmSync,
  rmdirSync,
};

export function createPlatformPackage({
  targetId,
  addon,
  outDirectory,
  manifestPath,
  release = false,
  publicPreview = false,
  io = nodeFileIo,
  fs = defaultPackageFs,
}) {
  if (publicPreview && !release) {
    throw new Error('public preview requires release integrity');
  }
  const target = PLATFORM_TARGETS.find((candidate) => candidate.id === targetId);
  if (target === undefined) {
    throw new Error(
      `unknown target "${targetId}"; expected one of ${PLATFORM_TARGETS.map((t) => t.id).join(', ')}`,
    );
  }
  if (!existsSync(addon)) {
    throw new Error(
      `the addon file does not exist: ${addon} (build it with \`npm run build:node\`)`,
    );
  }
  // One descriptor-based measurement (scripts/native-manifest.mjs): a FIFO, a directory or another
  // special file is rejected without blocking, the size is bounded, both reads must agree, and the
  // leading bytes for the binary-format check come from the first read.
  const measured = measureArtifact(addon, { io, headerBytes: target.magic.length });
  if (!measured.header.equals(target.magic)) {
    throw new Error(
      `${addon} is not a ${target.format} binary, so it cannot be the ${target.id} addon`,
    );
  }

  const sdk = JSON.parse(readFileSync(join(root, 'sdk', 'typescript', 'package.json'), 'utf8'));
  const sdkVersion = readSdkVersion();
  if (publicPreview && (sdkVersion !== '0.1.0-preview.1' || sdk.private !== false)) {
    throw new Error('public preview requires the approved public SDK candidate');
  }
  const { manifest: integrity, entry } = approvedEntry({
    manifestPath,
    targetId: target.id,
    sdkVersion,
    release,
    io,
  });
  const sourceProblem = measurementProblem(measured, entry);
  if (sourceProblem !== undefined) {
    throw new Error(
      `${addon} does not match the ${integrity.channel} manifest entry for ${target.id}: ${sourceProblem}`,
    );
  }

  const directory = join(outDirectory, target.packageName.split('/')[1]);
  if (existsSync(directory) && readdirSync(directory).length > 0) {
    throw new Error(`refusing to write into a non-empty directory: ${directory}`);
  }
  fs.mkdirSync(outDirectory, { recursive: true });
  const staging = fs.mkdtempSync(join(outDirectory, `.${basename(directory)}.partial-`));
  try {
    const stagedAddon = join(staging, ADDON_FILE);
    fs.copyArtifact(addon, stagedAddon, { io });
    const copyProblem = measurementProblem(measureArtifact(stagedAddon, { io }), entry);
    if (copyProblem !== undefined) {
      throw new Error(
        `the addon copied into the package does not match the ${integrity.channel} manifest entry for ${target.id}: ${copyProblem}`,
      );
    }
    if (release && target.format === 'PE') {
      // Phase 3 (design 7.3, 8.3): the imported DLLs of a Windows release addon must equal the
      // approved set, which the SDK's runtime directory check relies on. The bytes checked are
      // the copied addon's, and they must still be the approved ones.
      const copied = readArtifactBytes(stagedAddon, { io });
      if (copied.size !== entry.size || copied.sha256 !== entry.sha256) {
        throw new Error(`the addon copied into the package changed before its import check`);
      }
      requireApprovedImports(copied.bytes, `the ${target.id} addon`);
    }
    const packageManifest = {
      name: target.packageName,
      version: sdk.version,
      private: !publicPreview,
      ...(publicPreview ? { publishConfig: { access: 'public', tag: 'preview' } } : {}),
      description: `Native addon of @solqrypt/sdk for ${target.platform} ${target.arch}. ${publicPreview ? 'Experimental public preview; not security-audited.' : 'Experimental, unpublished and not security-audited.'} It contains no cryptographic logic beyond the compiled Rust core.`,
      license: 'MIT',
      os: [target.platform],
      cpu: [target.arch],
      files: [ADDON_FILE, 'LICENSE', 'README.md'],
      exports: { './package.json': './package.json' },
      engines: sdk.engines,
      solqrypt: {
        kind: 'native-addon',
        platform: target.platform,
        arch: target.arch,
        runtime: target.runtime,
        addon: ADDON_FILE,
        addonSha256: entry.sha256,
        sdkVersion: sdk.version,
        integrityChannel: integrity.channel,
      },
    };
    writeFileSync(join(staging, 'package.json'), `${JSON.stringify(packageManifest, null, 2)}\n`);
    copyFileSync(join(root, 'LICENSE'), join(staging, 'LICENSE'));
    const origin =
      integrity.channel === 'local'
        ? `**Private test package.** The addon is a local build, pinned by a \`local\` integrity
manifest of the SDK. It is not an official release package and must not be distributed as one.`
        : 'The addon is pinned by the release integrity manifest of `@solqrypt/sdk` ' +
          `${sdk.version}.`;
    writeFileSync(
      join(staging, 'README.md'),
      `# ${target.packageName}

Native addon of \`@solqrypt/sdk\` for ${target.platform} ${target.arch}. It is loaded by
\`@solqrypt/sdk/node\`; do not import it directly.

> ${publicPreview ? '**Status: experimental. Public developer preview.**' : '**Status: experimental. Not published to npm.** This package is marked `private`.'} It has not
> been independently security-audited and is not FIPS validated or certified. It does **not**
> currently protect Solana wallets, accounts or transactions against quantum attacks.

The addon was compiled from the repository before packing. Installing this package compiles
nothing.

${origin}
`,
    );
    if (existsSync(directory)) {
      // Checked empty above; an empty directory is replaced by the assembled one.
      fs.rmdirSync(directory);
    }
    fs.renameSync(staging, directory);
    return { directory, manifest: packageManifest };
  } catch (error) {
    fs.rmSync(staging, { recursive: true, force: true });
    throw error;
  }
}

function parseArguments(argv) {
  const options = {};
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === '--list-targets') {
      options.list = true;
    } else if (argument === '--public-preview') {
      options.publicPreview = true;
    } else if (argument === '--release') {
      options.release = true;
    } else if (['--addon', '--manifest', '--out', '--target'].includes(argument)) {
      index += 1;
      options[argument.slice(2)] = argv[index];
    } else {
      throw new Error(`unknown argument: ${argument}`);
    }
  }
  return options;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const options = parseArguments(process.argv.slice(2));
    if (options.list === true) {
      console.log(
        JSON.stringify(
          PLATFORM_TARGETS.map(({ id, packageName, platform, arch, runtime }) => ({
            id,
            packageName,
            platform,
            arch,
            runtime,
          })),
        ),
      );
    } else {
      if (
        options.addon === undefined ||
        options.out === undefined ||
        options.manifest === undefined
      ) {
        throw new Error(
          'usage: --addon <file.node> --manifest <native-integrity.json> --out <directory> ' +
            '[--target <name>] [--release]',
        );
      }
      const { directory, manifest } = createPlatformPackage({
        targetId: options.target ?? hostTargetId(),
        addon: resolve(options.addon),
        outDirectory: resolve(options.out),
        manifestPath: resolve(options.manifest),
        release: options.release === true,
        publicPreview: options.publicPreview === true,
      });
      console.log(`${manifest.name}@${manifest.version} -> ${directory}`);
    }
  } catch (error) {
    console.error(`FAIL: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}
