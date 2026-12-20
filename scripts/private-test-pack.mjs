// The explicit, private test-packing workflow of the SDK (milestone M4.2.1b phase 2).
//
// Release packaging (`npm pack` in sdk/typescript, whose `prepack` runs
// scripts/check-package-artifacts.mjs) accepts only a `release` integrity manifest. The packaging
// tests (scripts/test-packed-consumer.mjs, scripts/test-native-packages.mjs) need tarballs of a
// developer's own build instead, which carries the `local` manifest written by
// `npm run build:node`. They pack through packPrivateTestSdk() below, and nothing else does:
//
//   1. check the SDK directory in the private test mode: dist/ and wasm/ present, and a valid
//      canonical `local` manifest for the exact SDK version. A release manifest is refused, so a
//      test pack never takes, converts or overwrites one;
//   2. run `npm pack --ignore-scripts` in a new, uniquely named staging directory inside the
//      destination, which skips the release `prepack` check for this one command only (step 1
//      replaces it). No environment variable, configuration or package.json change is involved,
//      so nothing persists that could affect a later release pack. Because npm writes only into
//      the staging directory, an existing release tarball (which has npm's plain file name) or any
//      other file in the destination is never overwritten;
//   3. verify the staged tarball itself: it must contain package.json and native-integrity.json;
//      the packed manifest must be byte-identical to the manifest checked in step 1 and a valid
//      `local` manifest for the version; the packed package.json must keep `private: true` and the
//      release `prepack` script unchanged;
//   4. publish it as `<name>-<version>-private-test-local.tgz` with a hard link, which fails rather
//      than replace an existing file (also against a concurrent run), so it cannot be taken for a
//      release tarball. The staging directory is removed whether this succeeds or fails.
//
// The result is a private test package. It is never published by this workflow.
//
// Command line (for a manual test installation of a local build, docs/runtimes.md):
//
//   npm run pack:private-test -- <destination directory>
//
// `npm run` provides npm_execpath, the npm CLI used for `npm pack`.

import { spawnSync } from 'node:child_process';
import {
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { PACKAGE_MANIFEST_FILE, packageArtifactProblems } from './check-package-artifacts.mjs';
import { readManifestFile, readSdkVersion, validateManifestBytes } from './native-manifest.mjs';

export const PRIVATE_TEST_SUFFIX = '-private-test-local.tgz';

function runOrThrow(run, command, args, options, what) {
  const result = run(command, args, { encoding: 'utf8', ...options });
  if (result.error !== undefined || result.status !== 0) {
    const detail = `${result.stderr ?? ''}${result.error === undefined ? '' : String(result.error)}`
      .trim()
      .split(/\r?\n/)
      .slice(0, 3)
      .join(' | ');
    throw new Error(`${what} failed: ${detail}`);
  }
  return result.stdout ?? '';
}

/** Lists the member paths of a .tgz, without the leading `package/`. */
export function listTarball(tarball, run = spawnSync) {
  return runOrThrow(run, 'tar', ['-tzf', tarball], {}, `listing ${tarball}`)
    .split(/\r?\n/)
    .filter((line) => line !== '')
    .map((line) => line.replace(/^package\//, ''));
}

/** The file name `npm pack` gives a package: `@scope/name` 1.2.3 -> scope-name-1.2.3.tgz. */
export function npmTarballName(name, version) {
  return `${String(name).replace(/^@/, '').replace('/', '-')}-${String(version)}.tgz`;
}

/**
 * Packs the SDK in `sdkDirectory` as a private test package into `destination` and verifies the
 * tarball. Returns `{ tarball, listing, manifest }`. Throws when any step fails.
 *
 * `npm pack` runs in a new, uniquely named staging directory inside `destination`, so it can never
 * write over a file that is already there (a release tarball has the plain name that `npm pack`
 * uses). The staged tarball is verified first, and only then published under the explicit
 * `-private-test-local.tgz` name with a hard link, which fails instead of replacing a file that
 * exists, also when another run creates it at the same moment. The staging directory is removed
 * on every path; nothing else in `destination` is changed.
 */
export function packPrivateTestSdk({ sdkDirectory, destination, npmCli, run = spawnSync }) {
  const problems = packageArtifactProblems(sdkDirectory, { mode: 'private-test-local' });
  if (problems.length > 0) {
    throw new Error(`the SDK cannot be packed for private tests: ${problems.join('; ')}`);
  }
  const sdkVersion = readSdkVersion(join(sdkDirectory, 'package.json'));
  const expected = readManifestFile(join(sdkDirectory, PACKAGE_MANIFEST_FILE));
  const sdkPackage = JSON.parse(readFileSync(join(sdkDirectory, 'package.json'), 'utf8'));
  const packedName = npmTarballName(sdkPackage.name, sdkVersion);
  const tarball = join(destination, packedName.replace(/\.tgz$/, PRIVATE_TEST_SUFFIX));
  if (existsSync(tarball)) {
    throw new Error(`refusing to overwrite an existing private test package: ${tarball}`);
  }

  const staging = mkdtempSync(join(destination, '.private-test-pack-'));
  try {
    runOrThrow(
      run,
      process.execPath,
      [npmCli, 'pack', '--ignore-scripts', '--offline', '--pack-destination', staging],
      { cwd: sdkDirectory },
      'npm pack --ignore-scripts',
    );
    const created = readdirSync(staging);
    if (created.length !== 1 || created[0] !== packedName) {
      throw new Error(
        `npm pack produced ${created.length === 0 ? 'nothing' : created.join(', ')} instead of ${packedName}`,
      );
    }
    const staged = join(staging, packedName);

    const listing = listTarball(staged, run);
    for (const required of ['package.json', PACKAGE_MANIFEST_FILE]) {
      if (!listing.includes(required)) {
        throw new Error(`the packed tarball does not contain ${required}`);
      }
    }
    const extracted = join(staging, 'verify');
    mkdirSync(extracted);
    runOrThrow(
      run,
      'tar',
      ['-xzf', staged, '-C', extracted, 'package/package.json', `package/${PACKAGE_MANIFEST_FILE}`],
      {},
      'extracting the packed tarball',
    );
    const packedManifest = readManifestFile(join(extracted, 'package', PACKAGE_MANIFEST_FILE));
    if (!packedManifest.equals(expected)) {
      throw new Error(
        `the manifest in the packed tarball differs from the SDK's ${PACKAGE_MANIFEST_FILE}`,
      );
    }
    const validation = validateManifestBytes(packedManifest, { sdkVersion, channel: 'local' });
    if (!validation.ok) {
      throw new Error(`the manifest in the packed tarball is not usable: ${validation.problem}`);
    }
    const packedPackage = JSON.parse(
      readFileSync(join(extracted, 'package', 'package.json'), 'utf8'),
    );
    if (packedPackage.private !== true) {
      throw new Error('the packed tarball is not marked private');
    }
    if (packedPackage.scripts?.prepack !== sdkPackage.scripts?.prepack) {
      throw new Error('the packed tarball does not keep the release prepack script');
    }

    // Publish the verified tarball under its private test name, never over an existing file.
    try {
      linkSync(staged, tarball);
    } catch (error) {
      throw new Error(
        error?.code === 'EEXIST'
          ? `refusing to overwrite an existing private test package: ${tarball}`
          : `cannot publish ${tarball}: ${String(error?.code ?? error)}`,
        { cause: error },
      );
    }
    return { tarball, listing, manifest: validation.manifest };
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [destination, ...rest] = process.argv.slice(2);
    if (destination === undefined || rest.length > 0) {
      throw new Error('usage: npm run pack:private-test -- <destination directory>');
    }
    const npmCli = process.env.npm_execpath;
    if (npmCli === undefined || npmCli === '') {
      throw new Error(
        'npm_execpath is not set; run it with `npm run pack:private-test -- <directory>`',
      );
    }
    const { tarball } = packPrivateTestSdk({
      sdkDirectory: join(
        resolve(dirname(fileURLToPath(import.meta.url)), '..'),
        'sdk',
        'typescript',
      ),
      destination: resolve(destination),
      npmCli,
    });
    console.log(`Private test package (local manifest, not a release): ${tarball}`);
  } catch (error) {
    console.error(`FAIL: ${error instanceof Error ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}
