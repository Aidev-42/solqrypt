// Post-link stripping of the Linux native addon, used by scripts/build-node-addon.mjs.
//
// What is done
// ------------
// A Linux release build copies the addon from Cargo's output with
//
//   strip --strip-all -o <candidate>.partial <cargo output>
//
// and then renames the result to the candidate, so an interrupted strip never leaves a
// half-written file. Since milestone M4.2.1b phase 2 the candidate is staged in
// target/solqrypt-native-staging/, outside the SDK, and published to the SDK only after it has been
// pinned by the local integrity manifest (scripts/native-publication.mjs); before, the strip
// output went to `<destination>.partial` next to the SDK destination. The output path does not
// change the bytes strip writes. GNU strip removes the static symbol table (`.symtab`, `.strtab`)
// and rewrites the section-name table; `.comment` is kept. Measured on Linux x64 (binutils 2.42):
// the executable code, read-only data, unwind and relocation data, the dynamic symbol table and
// the Node-API entry point `napi_register_module_v1` were byte-identical before and after; only
// the three ELF header fields that describe the section-header table changed (`e_shoff`,
// `e_shnum`, `e_shstrndx`). The Cargo output itself is left untouched. Debug builds, other
// platforms and the WebAssembly build are not stripped.
//
// Tool requirement
// ----------------
// GNU strip from GNU binutils must be on PATH (Debian and Ubuntu: the `binutils` package). The
// first line of `strip --version` must start with "GNU strip". No other implementation is used:
// LLVM's strip also removes `.comment` and gives a different file. No minimum binutils version is
// claimed; another version is expected to keep the loaded bytes but may lay out the rest of the
// file differently, so the file hash may differ.
//
// Failure behaviour
// -----------------
// Once a build attempt has started, the addon already at the destination (from an earlier build)
// is moved to `target/solqrypt-previous-addon/`, outside the SDK (preservePreviousAddon). Since
// phase 2 this applies to every build attempt, not only Linux release builds, and the local
// manifest is removed first (scripts/native-publication.mjs). If the new build then fails for any
// reason (policy refusal, missing or non-GNU strip, Cargo failure, strip failure), the destination
// stays empty, so an old binary can never be taken for, or packaged as, the result of this build.
// The previous addon is kept there and the error says where. There is no silent fallback to an
// unstripped addon and no opt-out. failureNotice() below is the phase 1 wording, kept for its
// tests; the build now reports failures with the notice of scripts/native-publication.mjs.

import { copyFileSync, existsSync, mkdirSync, renameSync, rmSync, statSync } from 'node:fs';
import path from 'node:path';

export const STRIP_PROGRAM = 'strip';
export const PREVIOUS_ADDON_DIRECTORY = ['target', 'solqrypt-previous-addon'];

/** Stripping applies to Linux release builds only. */
export function linuxStripApplies({ platform, profile }) {
  return platform === 'linux' && profile === 'release';
}

/** True when the output of `strip --version` comes from GNU binutils. */
export function isGnuStrip(versionText) {
  const firstLine = String(versionText)
    .split(/\r?\n/)
    .find((line) => line.trim() !== '');
  return firstLine !== undefined && firstLine.trimStart().startsWith('GNU strip');
}

/** The arguments of the strip call: Cargo output in, temporary file out. */
export function stripArguments(input, output) {
  return ['--strip-all', '-o', output, input];
}

/** Where the previous addon is kept while a new build runs: outside the SDK, under target/. */
export function previousAddonPath(root, destination, pathApi = path) {
  return pathApi.join(root, ...PREVIOUS_ADDON_DIRECTORY, pathApi.basename(destination));
}

/**
 * Checks that `strip` is GNU strip. `run(args)` runs the program and returns its standard output.
 * Returns the first line of the version output.
 */
export function requireGnuStrip(run) {
  let text;
  try {
    text = run(['--version']);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new Error(
      `GNU strip (GNU binutils) is required for a Linux release build of the native addon, but ` +
        `\`${STRIP_PROGRAM} --version\` could not be run (${reason}). Install binutils (Debian and ` +
        'Ubuntu: the binutils package) and run the build again.',
      { cause: error },
    );
  }
  if (!isGnuStrip(text)) {
    const firstLine = String(text).split(/\r?\n/)[0] ?? '';
    throw new Error(
      `GNU strip (GNU binutils) is required for a Linux release build of the native addon, but ` +
        `\`${STRIP_PROGRAM}\` on PATH reports "${firstLine}". Other strip programs are not used, ` +
        'because they change the file differently. Put GNU strip first on PATH and run the build again.',
    );
  }
  return String(text).split(/\r?\n/)[0].trim();
}

const defaultFs = { copyFileSync, existsSync, mkdirSync, renameSync, rmSync, statSync };

/**
 * Moves the addon at `destination`, if any, to `backup`. Returns `backup` when something was
 * moved, `undefined` otherwise (an earlier backup is then kept as it is).
 */
export function preservePreviousAddon({ destination, backup, fs = defaultFs, pathApi = path }) {
  if (!fs.existsSync(destination)) {
    return undefined;
  }
  fs.mkdirSync(pathApi.dirname(backup), { recursive: true });
  // Copy, then remove: works across file systems, and the destination is only removed once the
  // copy exists.
  fs.copyFileSync(destination, backup);
  fs.rmSync(destination, { force: true });
  return backup;
}

/**
 * Strips `source` into `<destination>.partial` and renames it to `destination`. On any error
 * the partial file is removed and `destination` is not written.
 */
export function installStrippedAddon({ source, destination, runStrip, fs = defaultFs }) {
  const partial = `${destination}.partial`;
  fs.rmSync(partial, { force: true });
  try {
    runStrip(stripArguments(source, partial));
    if (!fs.existsSync(partial) || fs.statSync(partial).size === 0) {
      throw new Error(`strip reported success but did not write ${partial}`);
    }
    fs.renameSync(partial, destination);
  } catch (error) {
    fs.rmSync(partial, { force: true });
    throw error;
  }
}

/** The explanation added when a stripped build fails. */
export function failureNotice({ destination, preserved, backup }) {
  const lines = [
    `The native addon build failed. ${destination} was not written, so no older addon is left ` +
      'where the SDK and the platform packages take it from.',
  ];
  if (preserved !== undefined) {
    lines.push(`The previous addon was moved to ${preserved}.`);
  } else if (backup !== undefined) {
    lines.push(`An addon kept from an earlier build may be at ${backup}.`);
  }
  return lines.join(' ');
}
