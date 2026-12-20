// Builds the Node.js native addon and publishes it where the SDK looks for it, together with a
// local integrity manifest that pins it:
//
//   sdk/typescript/native/solqrypt-node.<platform>-<arch>.node
//   sdk/typescript/native-integrity.json          (channel local, the host target only)
//
// Usage: node scripts/build-node-addon.mjs [--debug]
//
// Requires a Rust toolchain. Neither file is committed or published.
// The build passes `--remap-path-prefix` for the workspace and the Cargo registry (see
// scripts/remap-paths.mjs), keeping any RUSTFLAGS / CARGO_ENCODED_RUSTFLAGS you set.
// The addon is built for the Rust host only: a configured Cargo build target is refused before
// anything is built, because Cargo would then write the addon elsewhere and a stale file could be
// copied. A release build on a Rust host that uses the MSVC linker (`*-windows-msvc`) also passes
// `/Brepro` to the linker of the addon crate only. See scripts/native-build-command.mjs.
// A Linux release build strips the static symbol table with GNU strip (`--strip-all`, which keeps
// `.comment`) and requires GNU binutils. See scripts/linux-strip.mjs.
//
// Publication (milestone M4.2.1b phase 2) is fail-closed and described in
// scripts/native-publication.mjs: a preflight that changes nothing (the cooperative integrity
// lock target/solqrypt-native-integrity.lock, shared with `native-manifest.mjs generate` when it
// writes the SDK manifest; an existing release or malformed manifest refused; special files at the
// destinations refused), a rename-and-check invalidation of the manifest that never deletes a
// release manifest, then a build attempt that moves the previous addon to
// target/solqrypt-previous-addon/, stages the new addon outside the SDK, pins it, and publishes
// the addon and then the manifest. A failed attempt leaves nothing from this build at the
// destination, and its error reports what is actually there.
//
// Debug builds (`--debug`) are published the same way: no stripping and no /Brepro, and the
// manifest is a `local` manifest for the host target that pins the debug addon. The manifest has
// no profile field; `local` means "your own build", whatever its profile.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import path, { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { STRIP_PROGRAM, requireGnuStrip } from './linux-strip.mjs';
import {
  compilerOverrides,
  hostTripleFromVersionOutput,
  planNativeBuild,
} from './native-build-command.mjs';
import { BuildAttemptFailure, runNativeBuild } from './native-publication.mjs';
import { hostTargetId } from './native-targets.mjs';
import { cargoHomeDirectory, remappedCargoEnvironment } from './remap-paths.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const profile = process.argv.includes('--debug') ? 'debug' : 'release';

// Asked in the repository root, so that rust-toolchain.toml selects the same toolchain as cargo.
// Read at most once.
let hostTriple;
const readHostTriple = () => {
  hostTriple ??= hostTripleFromVersionOutput(
    execFileSync('rustc', ['-vV'], { cwd: root, encoding: 'utf8' }),
  );
  return hostTriple;
};

// An interrupt (Ctrl+C) also stops Cargo; it is recorded here so that the build attempt can clean
// up and release its lock instead of the process ending at once.
let interrupted;
const onSignal = (signal) => {
  interrupted = signal;
};
process.on('SIGINT', onSignal);
process.on('SIGTERM', onSignal);

try {
  runNativeBuild({
    root,
    profile,
    platform: process.platform,
    arch: process.arch,
    hostTarget: () => hostTargetId(),
    readHostTriple,
    compilerOverridden: () =>
      compilerOverrides({
        root,
        env: process.env,
        cargoHome: cargoHomeDirectory(process.env, homedir(), path, root),
        pathApi: path,
        exists: existsSync,
        readText: (file) => readFileSync(file, 'utf8'),
      }).length > 0,
    plan: () =>
      planNativeBuild({
        root,
        profile,
        platform: process.platform,
        env: process.env,
        readHostTriple,
      }),
    requireStrip: () =>
      requireGnuStrip((args) =>
        execFileSync(STRIP_PROGRAM, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }),
      ),
    // Absolute source paths (the Cargo registry, the workspace) are remapped to stable prefixes
    // so that they are not embedded in the addon. See scripts/remap-paths.mjs.
    runCargo: (buildArguments) =>
      execFileSync('cargo', buildArguments, {
        cwd: root,
        stdio: 'inherit',
        env: remappedCargoEnvironment({ root }),
      }),
    cargoTargetDirectory: () =>
      JSON.parse(
        execFileSync('cargo', ['metadata', '--format-version', '1', '--no-deps', '--locked'], {
          cwd: root,
          encoding: 'utf8',
          maxBuffer: 64 * 1024 * 1024,
        }),
      ).target_directory,
    runStrip: (args) => execFileSync(STRIP_PROGRAM, args, { stdio: 'inherit' }),
  });
} catch (error) {
  const kind = error instanceof BuildAttemptFailure ? 'build failed' : 'build refused';
  console.error(`FAIL (${kind}): ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
} finally {
  process.off('SIGINT', onSignal);
  process.off('SIGTERM', onSignal);
}
if (interrupted !== undefined) {
  console.error(`Interrupted by ${interrupted}.`);
  process.exitCode = 130;
}
