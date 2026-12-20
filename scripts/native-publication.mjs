// Fail-closed publication of the locally built native addon and its local integrity manifest
// (milestone M4.2.1b phase 2, revision 2). Used by scripts/build-node-addon.mjs; every program and
// file operation can be replaced, so that tests can make each step fail.
//
// What is published
// -----------------
//   sdk/typescript/native/solqrypt-node.<platform>-<arch>.node   the addon (as before)
//   sdk/typescript/native-integrity.json                          its local manifest
//
// The manifest has channel `local` and exactly one entry: the target of the running host
// (scripts/native-targets.mjs, hostTargetId). It pins the exact bytes installed at the
// destination, after Linux stripping and Windows /Brepro linking. Its digests are always computed
// from the newly built file; an existing manifest is never read for its digests.
//
// Preflight (a refusal here changes nothing)
// ------------------------------------------
//   1. The cooperative integrity lock target/solqrypt-native-integrity.lock (scripts/native-lock.mjs)
//      is created exclusively. `native-manifest.mjs generate` holds the same lock when it writes the
//      SDK manifest, so a local build and a release-manifest generation never run together.
//   2. An existing sdk/typescript/native-integrity.json is classified. A valid `release` manifest
//      is never overwritten: the build is refused and asks for its explicit removal. A file that
//      cannot be read, is not a regular file, or is not a valid canonical manifest is refused as
//      well; it is never assumed to be a local manifest. A valid `local` manifest is replaced.
//   3. The addon destination and the backup location must be absent or regular files (checked
//      with stat, which opens nothing, so a FIFO there cannot block the build).
//   4. The SDK version is read, and the host target is determined. On a host without a supported
//      target, or a Windows host whose Rust toolchain is not x86_64-pc-windows-msvc or cannot be
//      identified because a compiler override is configured, the addon is still built as before,
//      but no manifest is written: such a build is not pinned and cannot be packaged.
//
// Invalidation of the manifest (a refusal here also changes nothing)
// -------------------------------------------------------------------
//   5. The existing manifest is not deleted by name. It is renamed into a private quarantine
//      directory under target/, and the moved file itself is classified again. Only a valid local
//      manifest is deleted. Anything else (for example a release manifest created after the
//      preflight by a writer that ignored the lock) is put back with a hard link, which never
//      replaces a file, and the build is refused. If it cannot be put back, it stays in the
//      quarantine directory and the error says where. A release manifest is never deleted.
//
// Build attempt
// -------------
//   6. The existing addon is moved to target/solqrypt-previous-addon/ (outside the SDK and the
//      platform packages), and staged outputs left by an interrupted build are removed.
//   7. The build policy checks run (scripts/native-build-command.mjs), GNU strip is checked for a
//      Linux release build (scripts/linux-strip.mjs), and Cargo builds the addon.
//   8. The Cargo output is measured with the generator's descriptor-based reads (a FIFO or other
//      special file is rejected without blocking), then staged in target/solqrypt-native-staging/:
//      stripped there (Linux release) or copied there with copyRegularFile (non-blocking open,
//      size bound, no overwrite, every write completed and the written size checked); a copy is
//      then measured again and must equal the Cargo output in size and SHA-256 (revision 3).
//   9. The candidate's leading bytes, taken from the first of its two checked reads, must describe
//      a binary of the host target (ELF x86-64 or PE x64). The local manifest is generated,
//      validated and written next to it.
//  10. The candidate is published with a hard link (never replaces an existing file) and checked
//      against the staged manifest; the manifest is published last, also with a hard link, and
//      checked against the destination once more.
//
// A failure before step 5 or 6 has changed anything is reported as a refusal that left the
// previous addon and manifest as they were. A later failure removes everything this attempt
// published (the manifest before the addon) and its staged outputs, and the error reports what is
// actually present at the destination and where the previous addon was kept. A manifest this
// attempt did not publish is never removed. These are separate file-system operations, not one
// atomic transaction: between the two publications, and while a failure is being cleaned up, the
// destination can briefly hold the new addon without a manifest; an addon without a manifest entry
// is never authorized. The lock coordinates the supported writers only; it does not stop other
// programs from changing the files, and no check here is atomic against them.

import {
  closeSync,
  copyFileSync,
  existsSync,
  fstatSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  rmdirSync,
  statSync,
  writeFileSync,
  writeSync,
} from 'node:fs';
import path from 'node:path';

import {
  installStrippedAddon,
  linuxStripApplies,
  preservePreviousAddon,
  previousAddonPath,
} from './linux-strip.mjs';
import { LockRefusal, acquireIntegrityLock, integrityLockPath } from './native-lock.mjs';
import {
  buildManifest,
  checkManifest,
  copyRegularFile,
  measureArtifact,
  nodeFileIo,
  readManifestFile,
  readSdkVersion,
  serializeManifest,
  validateManifestBytes,
} from './native-manifest.mjs';
import { PLATFORM_TARGETS } from './native-targets.mjs';

export { INTEGRITY_LOCK_FILE } from './native-lock.mjs';
export const SDK_MANIFEST_FILE = 'native-integrity.json';
export const STAGING_DIRECTORY = ['target', 'solqrypt-native-staging'];
export const QUARANTINE_DIRECTORY = ['target', 'solqrypt-native-invalidated'];

/** The Rust host triple a pinned build must use, for the targets where it is checked. */
export const RUST_HOST_FOR_TARGET = { 'win32-x64-msvc': 'x86_64-pc-windows-msvc' };

export const LIBRARY_NAMES = {
  linux: 'libsolqrypt_node.so',
  darwin: 'libsolqrypt_node.dylib',
  win32: 'solqrypt_node.dll',
};

/** The number of leading bytes kept for the binary-format check. */
export const HEADER_BYTES = 4096;

/** A refusal: the previous addon and manifest were left as they were. */
export class PreflightRefusal extends Error {}

/** A failure after the attempt changed files: nothing from this attempt was left published. */
export class BuildAttemptFailure extends Error {}

export const defaultPublicationFs = {
  closeSync,
  copyArtifact: (source, destination, options) => copyRegularFile(source, destination, options),
  copyFileSync,
  existsSync,
  fstatSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  rmdirSync,
  statSync,
  writeFileSync,
  writeSync,
};

/** The files this module reads and writes, for one platform and architecture. */
export function nativeBuildPaths({ root, platform, arch, pathApi = path }) {
  const sdk = pathApi.join(root, 'sdk', 'typescript');
  const destination = pathApi.join(sdk, 'native', `solqrypt-node.${platform}-${arch}.node`);
  return {
    sdk,
    packageJson: pathApi.join(sdk, 'package.json'),
    manifest: pathApi.join(sdk, SDK_MANIFEST_FILE),
    destination,
    backup: previousAddonPath(root, destination, pathApi),
    lock: integrityLockPath(root, pathApi),
    staging: pathApi.join(root, ...STAGING_DIRECTORY),
    quarantine: pathApi.join(root, ...QUARANTINE_DIRECTORY),
  };
}

function message(error) {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Checks that the leading bytes of an artifact describe a binary of the target: ELF, 64-bit,
 * little-endian, x86-64 for linux-x64-gnu; PE with machine x64 for win32-x64-msvc. Returns a
 * problem description, or undefined.
 */
export function artifactTargetProblem(header, targetId) {
  const target = PLATFORM_TARGETS.find((candidate) => candidate.id === targetId);
  if (target === undefined) {
    return `unknown target ${String(targetId)}`;
  }
  if (!header.subarray(0, target.magic.length).equals(target.magic)) {
    return `it is not ${target.format === 'ELF' ? 'an' : 'a'} ${target.format} binary`;
  }
  if (target.format === 'ELF') {
    if (
      header.length < 20 ||
      header[4] !== 2 ||
      header[5] !== 1 ||
      header.readUInt16LE(18) !== 62
    ) {
      return 'it is not a 64-bit little-endian x86-64 ELF binary';
    }
    return undefined;
  }
  if (header.length < 64) {
    return 'its PE header is incomplete';
  }
  const offset = header.readUInt32LE(0x3c);
  if (
    offset + 6 > header.length ||
    !header.subarray(offset, offset + 4).equals(Buffer.from('PE\0\0', 'latin1')) ||
    header.readUInt16LE(offset + 4) !== 0x8664
  ) {
    return 'it is not a PE binary for x64';
  }
  return undefined;
}

/**
 * Creates the integrity lock for a build and returns a function that removes it. A held lock (of
 * any file type) is a preflight refusal; its content is read only without blocking.
 */
export function acquireBuildLock({
  lockPath,
  fs = defaultPublicationFs,
  pid = process.pid,
  now = () => new Date(),
  isProcessAlive,
  pathApi = path,
}) {
  try {
    return acquireIntegrityLock({
      lockPath,
      purpose: 'native addon build',
      fs,
      pid,
      now,
      ...(isProcessAlive === undefined ? {} : { isProcessAlive }),
      pathApi,
    });
  } catch (error) {
    if (error instanceof LockRefusal) {
      throw new PreflightRefusal(error.message, { cause: error });
    }
    throw error;
  }
}

/** Classifies manifest bytes found at the SDK manifest path. */
function manifestVerdict(bytes) {
  const validation = validateManifestBytes(bytes);
  if (!validation.ok) {
    return { state: 'invalid', problem: validation.problem };
  }
  return { state: validation.manifest.channel, sdkVersion: validation.manifest.sdkVersion };
}

function refusalFor(manifestPath, verdict) {
  if (verdict.state === 'release') {
    return (
      `${manifestPath} is a release integrity manifest (SDK ${verdict.sdkVersion}). A local build ` +
      'never overwrites, converts or deletes a release manifest. Remove it explicitly (keep a copy ' +
      'if you need it) and run the build again.'
    );
  }
  return (
    `The existing integrity manifest ${manifestPath} is not a valid manifest (${verdict.problem}). ` +
    'It is not treated as a local manifest. Inspect it and remove it explicitly if it is not ' +
    'needed, then run the build again.'
  );
}

/**
 * Classifies an existing SDK manifest: `{ state: 'absent' }`, or `{ state: 'local' }` for a valid
 * canonical local manifest. Anything else is refused, never treated as local.
 */
export function classifyExistingManifest({ manifestPath, fs = defaultPublicationFs, io }) {
  try {
    fs.lstatSync(manifestPath);
  } catch (error) {
    if (error?.code === 'ENOENT') {
      return { state: 'absent' };
    }
    throw new PreflightRefusal(
      `cannot inspect the existing integrity manifest ${manifestPath}: ${message(error)}. Nothing was changed.`,
      { cause: error },
    );
  }
  let bytes;
  try {
    bytes = readManifestFile(manifestPath, { io });
  } catch (error) {
    throw new PreflightRefusal(
      `The existing integrity manifest ${manifestPath} cannot be used (${message(error)}). It is ` +
        'not treated as a local manifest. Inspect it and remove it explicitly if it is not ' +
        'needed, then run the build again. Nothing was changed.',
      { cause: error },
    );
  }
  const verdict = manifestVerdict(bytes);
  if (verdict.state !== 'local') {
    throw new PreflightRefusal(`${refusalFor(manifestPath, verdict)} Nothing was changed.`);
  }
  return { state: 'local' };
}

/** Refuses when `file` exists and is not a regular file. Uses stat only: nothing is opened. */
function requireAbsentOrRegular(fs, file, what) {
  let stats;
  try {
    stats = fs.statSync(file);
  } catch (error) {
    if (error?.code === 'ENOENT') {
      return;
    }
    throw new PreflightRefusal(
      `cannot inspect ${what} ${file}: ${message(error)}. Nothing was changed.`,
    );
  }
  if (!stats.isFile()) {
    throw new PreflightRefusal(
      `${what} ${file} exists but is not a regular file. Remove it by hand and run the build ` +
        'again. Nothing was changed.',
    );
  }
}

/**
 * Moves the existing manifest out of the SDK and deletes it only if the moved file is a valid
 * local manifest. Anything else is put back without replacing a file, and the build is refused.
 * Returns true when a local manifest was removed.
 */
function invalidateManifest({ paths, fs, io, pathApi, checkpoint }) {
  fs.mkdirSync(paths.quarantine, { recursive: true });
  const holder = fs.mkdtempSync(pathApi.join(paths.quarantine, 'manifest-'));
  const moved = pathApi.join(holder, SDK_MANIFEST_FILE);
  try {
    fs.renameSync(paths.manifest, moved);
  } catch (error) {
    fs.rmSync(holder, { recursive: true, force: true });
    if (error?.code === 'ENOENT') {
      return false;
    }
    throw new PreflightRefusal(
      `cannot move the existing integrity manifest ${paths.manifest} aside: ${message(error)}. ` +
        'Nothing was changed.',
      { cause: error },
    );
  }
  checkpoint('classify-moved-manifest');
  let verdict;
  try {
    verdict = manifestVerdict(readManifestFile(moved, { io }));
  } catch (error) {
    verdict = { state: 'invalid', problem: message(error) };
  }
  if (verdict.state === 'local') {
    fs.rmSync(holder, { recursive: true, force: true });
    return true;
  }
  // Not ours to delete: put it back where it was, never over another file.
  try {
    fs.linkSync(moved, paths.manifest);
  } catch (error) {
    throw new PreflightRefusal(
      `${refusalFor(paths.manifest, verdict)} It appeared after the preflight check and was moved ` +
        `aside; it could not be put back (${message(error)}), so it is kept at ${moved}. ` +
        'Nothing else was changed.',
      { cause: error },
    );
  }
  fs.rmSync(holder, { recursive: true, force: true });
  throw new PreflightRefusal(
    `${refusalFor(paths.manifest, verdict)} It appeared after the preflight check and was left ` +
      'in place. Nothing was changed.',
  );
}

/**
 * Decides which target a build is pinned for: `{ targetId }`, or `{ reason }` when the build is
 * not pinned (no manifest is written).
 */
export function resolvePinTarget({ platform, hostTarget, readHostTriple, compilerOverridden }) {
  let targetId;
  try {
    targetId = hostTarget();
  } catch (error) {
    return { reason: `this host has no supported native target (${message(error)})` };
  }
  const expectedTriple = RUST_HOST_FOR_TARGET[targetId];
  if (expectedTriple !== undefined) {
    if (compilerOverridden()) {
      return {
        reason:
          'a compiler override (RUSTC, CARGO_BUILD_RUSTC or build.rustc) is configured, so the ' +
          `Rust toolchain cannot be confirmed as ${expectedTriple}`,
      };
    }
    const triple = readHostTriple();
    if (triple !== expectedTriple) {
      return {
        reason: `the Rust host is ${triple}; target ${targetId} requires ${expectedTriple}`,
      };
    }
  }
  return { targetId, platform };
}

/** Describes what is actually at the destination after a failed attempt. */
function failureNotice({ paths, preserved, removedManifest, fs }) {
  const present = (file) => {
    try {
      fs.lstatSync(file);
      return true;
    } catch {
      return false;
    }
  };
  const lines = [
    'The native addon build failed. Nothing from this build was published (anything it had ' +
      'published was removed again).',
  ];
  lines.push(
    present(paths.destination)
      ? `${paths.destination} is present, but it was not written by this build and no manifest of this build pins it.`
      : `${paths.destination} is absent.`,
  );
  if (present(paths.manifest)) {
    lines.push(`${paths.manifest} is present; it was not written by this build.`);
  } else {
    lines.push(
      `${paths.manifest} is absent${removedManifest ? ' (the previous local manifest was removed when the build started)' : ''}.`,
    );
  }
  if (preserved !== undefined) {
    lines.push(`The previous addon was moved to ${preserved}.`);
  } else if (fs.existsSync(paths.backup)) {
    lines.push(`An addon kept from an earlier build may be at ${paths.backup}.`);
  }
  return lines.join(' ');
}

/**
 * Builds the addon and publishes it with its local manifest. See the header for the steps.
 * Returns `{ destination, manifestPath, targetId, size, sha256 }` (`manifestPath`, `targetId`,
 * `size` and `sha256` are undefined for an unpinned build).
 *
 * `checkpoint(step)` is called before each step; tests throw from it to inject a failure there.
 */
export function runNativeBuild({
  root,
  profile,
  platform,
  arch,
  hostTarget,
  readHostTriple,
  compilerOverridden,
  plan,
  requireStrip,
  runCargo,
  cargoTargetDirectory,
  runStrip,
  fs = defaultPublicationFs,
  io = nodeFileIo,
  log = console.log,
  checkpoint = () => {},
  pid = process.pid,
  now = () => new Date(),
  isProcessAlive,
  pathApi = path,
}) {
  const libraryName = LIBRARY_NAMES[platform];
  if (libraryName === undefined) {
    throw new PreflightRefusal(`Unsupported platform for the native addon: ${platform}`);
  }
  const paths = nativeBuildPaths({ root, platform, arch, pathApi });
  const stripping = linuxStripApplies({ platform, profile });

  // Preflight.
  const releaseLock = acquireBuildLock({
    lockPath: paths.lock,
    fs,
    pid,
    now,
    isProcessAlive,
    pathApi,
  });
  let changed = false;
  let removedManifest = false;
  let preserved;
  let stage;
  let publishedAddon = false;
  let publishedManifest = false;
  try {
    classifyExistingManifest({ manifestPath: paths.manifest, fs, io });
    requireAbsentOrRegular(fs, paths.destination, 'The addon destination');
    requireAbsentOrRegular(fs, paths.backup, 'The previous-addon location');
    let sdkVersion;
    try {
      sdkVersion = readSdkVersion(paths.packageJson);
    } catch (error) {
      throw new PreflightRefusal(`${message(error)}. Nothing was changed.`, { cause: error });
    }
    const pin = resolvePinTarget({ platform, hostTarget, readHostTriple, compilerOverridden });

    // Invalidation: the manifest first, by rename-and-check (it refuses without changing anything).
    checkpoint('invalidate');
    removedManifest = invalidateManifest({ paths, fs, io, pathApi, checkpoint });
    changed = removedManifest;
    checkpoint('preserve');
    preserved = preservePreviousAddon({
      destination: paths.destination,
      backup: paths.backup,
      fs,
      pathApi,
    });
    changed = true;
    if (preserved !== undefined) {
      log(`Moved the previous addon to ${preserved} until the new build succeeds.`);
    }
    fs.rmSync(paths.staging, { recursive: true, force: true });

    checkpoint('plan');
    const buildArguments = plan();
    if (stripping) {
      log(`Stripping with ${requireStrip()}`);
    }
    checkpoint('cargo');
    runCargo(buildArguments);
    const source = pathApi.join(cargoTargetDirectory(), profile, libraryName);
    // Opened without blocking and checked to be a regular file before strip or the copy read it.
    checkpoint('check-source');
    const sourceMeasurement = measureArtifact(source, { io });

    fs.mkdirSync(paths.staging, { recursive: true });
    stage = fs.mkdtempSync(pathApi.join(paths.staging, 'build-'));
    const candidate = pathApi.join(stage, pathApi.basename(paths.destination));
    const stagedManifest = pathApi.join(stage, SDK_MANIFEST_FILE);
    checkpoint('stage');
    if (stripping) {
      installStrippedAddon({ source, destination: candidate, runStrip, fs });
    } else {
      fs.copyArtifact(source, candidate, { io });
      // The staged copy must be the complete Cargo output (review finding P2-F04): same size and
      // SHA-256, measured with the stable reads, before any manifest is generated for it.
      checkpoint('verify-copy');
      const copied = measureArtifact(candidate, { io });
      if (copied.size !== sourceMeasurement.size || copied.sha256 !== sourceMeasurement.sha256) {
        throw new Error(
          `the staged copy ${candidate} does not match the Cargo output ${source} ` +
            `(${String(copied.size)} bytes, SHA-256 ${copied.sha256}; expected ` +
            `${String(sourceMeasurement.size)} bytes, SHA-256 ${sourceMeasurement.sha256})`,
        );
      }
    }

    let entry;
    if (pin.targetId !== undefined) {
      checkpoint('check-target');
      const measured = measureArtifact(candidate, { io, headerBytes: HEADER_BYTES });
      const problem = artifactTargetProblem(measured.header, pin.targetId);
      if (problem !== undefined) {
        throw new Error(`the built addon cannot be pinned for ${pin.targetId}: ${problem}`);
      }
      checkpoint('digest');
      const manifest = buildManifest({
        sdkVersion,
        channel: 'local',
        targets: [{ id: pin.targetId, file: candidate }],
        io,
      });
      [entry] = manifest.targets;
      if (entry.size !== measured.size || entry.sha256 !== measured.sha256) {
        throw new Error(`the staged addon ${candidate} changed between two measurements`);
      }
      const text = serializeManifest(manifest);
      const validation = validateManifestBytes(Buffer.from(text, 'utf8'), {
        sdkVersion,
        channel: 'local',
      });
      if (!validation.ok) {
        throw new Error(`the generated local manifest is invalid: ${validation.problem}`);
      }
      checkpoint('write-manifest');
      fs.writeFileSync(stagedManifest, text, { flag: 'wx' });
    }

    checkpoint('publish-addon');
    fs.mkdirSync(pathApi.dirname(paths.destination), { recursive: true });
    fs.linkSync(candidate, paths.destination);
    publishedAddon = true;

    if (entry !== undefined) {
      const verify = (manifestPath, step) => {
        checkpoint(step);
        const result = checkManifest({
          manifestPath,
          sdkVersion,
          channel: 'local',
          targets: [{ id: pin.targetId, file: paths.destination }],
          io,
        });
        if (!result.ok) {
          throw new Error(
            `the published addon does not match its local manifest (${step}): ${result.problem}`,
          );
        }
      };
      verify(stagedManifest, 'verify-addon');
      checkpoint('publish-manifest');
      fs.linkSync(stagedManifest, paths.manifest);
      publishedManifest = true;
      verify(paths.manifest, 'verify-publication');
    }

    fs.rmSync(stage, { recursive: true, force: true });
    for (const directory of [paths.staging, paths.quarantine]) {
      try {
        fs.rmdirSync(directory);
      } catch {
        // Not empty or already gone; nothing depends on it.
      }
    }
    if (entry === undefined) {
      log(
        `Native addon written to ${paths.destination}${stripping ? ' (stripped)' : ''}. No local ` +
          `integrity manifest was written: ${pin.reason}. This build is not pinned and cannot be ` +
          'packaged.',
      );
    } else {
      log(`Native addon written to ${paths.destination}${stripping ? ' (stripped)' : ''}`);
      log(
        `Local integrity manifest written to ${paths.manifest} (channel local, target ` +
          `${pin.targetId}, ${String(entry.size)} bytes, SHA-256 ${entry.sha256})`,
      );
    }
    return {
      destination: paths.destination,
      manifestPath: entry === undefined ? undefined : paths.manifest,
      targetId: pin.targetId,
      size: entry?.size,
      sha256: entry?.sha256,
    };
  } catch (error) {
    if (error instanceof PreflightRefusal) {
      throw error;
    }
    if (!changed) {
      throw new PreflightRefusal(
        `${message(error)}\nThe build stopped before it changed any file: the previous addon and ` +
          'manifest, if any, were left as they were.',
        { cause: error },
      );
    }
    const cleanupProblems = [];
    const attempt = (action) => {
      try {
        action();
      } catch (cleanupError) {
        cleanupProblems.push(message(cleanupError));
      }
    };
    // Remove only what this attempt published: the manifest before the addon.
    if (publishedManifest) {
      attempt(() => fs.rmSync(paths.manifest, { force: true }));
    }
    if (publishedAddon) {
      attempt(() => fs.rmSync(paths.destination, { force: true }));
    }
    if (stage !== undefined) {
      attempt(() => fs.rmSync(stage, { recursive: true, force: true }));
    }
    const notice = failureNotice({ paths, preserved, removedManifest, fs });
    const cleanup =
      cleanupProblems.length === 0
        ? ''
        : ` Cleaning up failed (${cleanupProblems.join('; ')}): remove what this build left at ` +
          `${paths.manifest} and ${paths.destination} by hand before using or packaging the addon.`;
    throw new BuildAttemptFailure(`${message(error)}\n${notice}${cleanup}`, { cause: error });
  } finally {
    releaseLock();
  }
}
