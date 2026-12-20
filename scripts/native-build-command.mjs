// Chooses the Cargo command line that builds the Node.js native addon, and enforces the
// host-only build policy of scripts/build-node-addon.mjs.
//
// Host-only policy
// ----------------
// The addon is always built for the Rust host, and the script copies it from
// `<target directory>/<profile>/`. A configured build target (`CARGO_BUILD_TARGET`, or
// `build.target` in a Cargo configuration file) makes Cargo write to
// `<target directory>/<triple>/<profile>/` instead, even when the triple equals the host, so
// the script would copy a stale file left by an earlier host build. Such settings are therefore
// refused before Cargo runs, on every platform and for both profiles. They are not overridden:
// the user's configuration is left as it is and the build stops with an explanation.
// Cross-compiling the addon is not supported by this script.
//
// The configuration files are checked the way Cargo finds them: `.cargo/config.toml` and
// `.cargo/config` in the repository root and every parent directory, and `config.toml` and
// `config` in CARGO_HOME. The check is textual and errs on the side of refusing: a file is
// refused when a line outside full-line comments assigns a `target` key (bare, quoted, dotted
// or in an inline table), when it contains a TOML escape sequence that could spell the key,
// when it includes other files, or when it cannot be read. Keys such as `target-dir` and
// `[target.<triple>]` tables are allowed.
//
// Windows release builds and /Brepro
// ----------------------------------
// Release builds on a Rust host that links with the MSVC linker (`*-windows-msvc`) pass
// `/Brepro` to the linker of the final addon crate only, through `cargo rustc`:
//
//   cargo rustc -p solqrypt-node --locked --release -- -C link-arg=/Brepro
//
// Without it, the linker writes the link time into the PE header and into the debug directory
// (with a fresh PDB GUID), so two otherwise identical builds differ. With it, those fields are
// derived from the content instead and the PE carries a REPRO debug entry. This was measured on
// Windows x64 (two clean builds in different directories, same machine and toolchain): the two
// DLLs were byte-identical with the option and differed without it. It is not a claim about
// other machines or toolchain versions.
//
// The host is read from `rustc -vV` in the repository root (the toolchain rust-toolchain.toml
// selects). Because that decides whether `/Brepro` is passed, a Windows release build also
// refuses a compiler override that Cargo would use instead (`RUSTC`, `CARGO_BUILD_RUSTC`, or
// `build.rustc` in a configuration file). RUSTC_WRAPPER does not change the compiler and is
// allowed.
//
// The option is passed after `--`, so it reaches only the rustc invocation of the addon crate.
// It is not added to RUSTFLAGS or CARGO_ENCODED_RUSTFLAGS, so dependencies, the WebAssembly
// build and the path remapping from scripts/remap-paths.mjs are unaffected. Debug builds and
// all other hosts (Linux, macOS, `*-windows-gnu`) keep the plain `cargo build` command.

import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

import { cargoHomeDirectory } from './remap-paths.mjs';

export const PACKAGE = 'solqrypt-node';

/** The linker option, as passed to rustc after `--`. */
export const MSVC_REPRODUCIBLE_LINK_FLAGS = Object.freeze(['-C', 'link-arg=/Brepro']);

/**
 * Reads the `host:` line of `rustc -vV`.
 * Throws when it is missing, so that a Windows release build never silently loses the option.
 */
export function hostTripleFromVersionOutput(text) {
  const match = /^host:[ \t]*(\S+)[ \t]*\r?$/m.exec(String(text));
  if (match === null) {
    throw new Error('Could not read the "host:" line from the output of `rustc -vV`.');
  }
  return match[1];
}

/** True for Rust targets that link with the MSVC linker (link.exe). */
export function usesMsvcLinker(triple) {
  return /-windows-msvc$/.test(triple);
}

/** The Cargo configuration files Cargo reads for a build started in `root`, in its order. */
export function cargoConfigFiles({ root, cargoHome, pathApi = path }) {
  const files = [];
  for (let directory = pathApi.resolve(root); ;) {
    files.push(
      pathApi.join(directory, '.cargo', 'config.toml'),
      pathApi.join(directory, '.cargo', 'config'),
    );
    const parent = pathApi.dirname(directory);
    if (parent === directory) {
      break;
    }
    directory = parent;
  }
  files.push(pathApi.join(cargoHome, 'config.toml'), pathApi.join(cargoHome, 'config'));
  return [...new Set(files)];
}

/**
 * Why a Cargo configuration file might assign `key`, or `undefined` when it cannot.
 * Conservative by design: see the top of this file.
 */
export function configKeyReason(text, key) {
  const code = String(text)
    .split(/\r?\n/)
    .filter((line) => !/^[ \t]*#/.test(line))
    .join('\n');
  // The key as a whole word, optionally quoted, at the start of a line or after whitespace,
  // `{`, `,` or `.` (dotted keys), followed by `=`. `target-dir`, `target_os` or `xtarget`
  // do not match.
  const assignment = new RegExp(`(?:^|[\\s{,.])["']?${key}["']?[ \\t]*=`, 'm');
  if (assignment.test(code)) {
    return `it sets ${key}`;
  }
  if (/\\(?:u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|x[0-9A-Fa-f]{2})/.test(code)) {
    return `it contains a TOML escape sequence that could spell ${key}`;
  }
  if (/(^|\n)[ \t]*(?:include|"include"|'include')[ \t]*=/.test(code)) {
    return 'it includes other configuration files, which are not inspected';
  }
  return undefined;
}

function settingsFor({ variables, key, root, env, cargoHome, pathApi, exists, readText }) {
  const found = [];
  for (const name of Object.keys(env)) {
    if (variables.some((variable) => variable.toUpperCase() === name.toUpperCase())) {
      found.push(`the environment variable ${name}`);
    }
  }
  for (const file of cargoConfigFiles({ root, cargoHome, pathApi })) {
    let text;
    try {
      if (!exists(file)) {
        continue;
      }
      text = readText(file);
    } catch {
      found.push(`the Cargo configuration file ${file} (it could not be read)`);
      continue;
    }
    const reason = configKeyReason(text, key);
    if (reason !== undefined) {
      found.push(`the Cargo configuration file ${file} (${reason})`);
    }
  }
  return found;
}

/** Every place that sets, or might set, a Cargo build target. */
export function buildTargetSettings(options) {
  return settingsFor({ ...options, variables: ['CARGO_BUILD_TARGET'], key: 'target' });
}

/** Every place that sets, or might set, the compiler Cargo uses instead of `rustc`. */
export function compilerOverrides(options) {
  return settingsFor({ ...options, variables: ['RUSTC', 'CARGO_BUILD_RUSTC'], key: 'rustc' });
}

/**
 * Returns the Cargo arguments for the addon build.
 *
 * `readHostTriple` is called only for a release build on Windows, the only case in which the
 * answer can change the command. Its errors are not caught: the build stops instead of
 * continuing without the reproducibility option.
 */
export function nativeCargoArguments({ profile, platform, readHostTriple }) {
  if (profile !== 'release' && profile !== 'debug') {
    throw new Error(`Unknown build profile: ${String(profile)}`);
  }
  if (profile === 'debug') {
    return ['build', '-p', PACKAGE, '--locked'];
  }
  if (platform === 'win32') {
    const host = readHostTriple();
    if (usesMsvcLinker(host)) {
      return [
        'rustc',
        '-p',
        PACKAGE,
        '--locked',
        '--release',
        '--',
        ...MSVC_REPRODUCIBLE_LINK_FLAGS,
      ];
    }
  }
  return ['build', '-p', PACKAGE, '--locked', '--release'];
}

/**
 * Applies the host-only policy, then returns the Cargo arguments. Throws, before anything is
 * built, when the policy would be violated. Nothing in the environment or the configuration is
 * changed.
 */
export function planNativeBuild({
  root,
  profile,
  platform,
  env,
  readHostTriple,
  pathApi = path,
  home = homedir(),
  cargoHome = cargoHomeDirectory(env, home, pathApi, root),
  exists = existsSync,
  readText = (file) => readFileSync(file, 'utf8'),
}) {
  const lookup = { root, env, cargoHome, pathApi, exists, readText };
  const targets = buildTargetSettings(lookup);
  if (targets.length > 0) {
    throw new Error(
      `The native addon is built for the Rust host only, but a Cargo build target is configured in ` +
        `${targets.join(', ')}. With a build target Cargo writes the addon to ` +
        '<target directory>/<triple>/<profile>/, so this script would copy a stale file from an ' +
        'earlier host build. The setting is not overridden. Remove it for this build (for example ' +
        'unset CARGO_BUILD_TARGET) and run the build again; cross-compiling the addon is not ' +
        'supported by this script.',
    );
  }
  if (profile === 'release' && platform === 'win32') {
    const compilers = compilerOverrides(lookup);
    if (compilers.length > 0) {
      throw new Error(
        `A Windows release build reads the Rust host from \`rustc -vV\` to decide whether the ` +
          `MSVC linker option /Brepro applies, but Cargo would use another compiler configured ` +
          `in ${compilers.join(', ')}. The setting is not overridden. Remove it for this build ` +
          '(select the toolchain with rustup or rust-toolchain.toml instead) and run the build again.',
      );
    }
  }
  return nativeCargoArguments({ profile, platform, readHostTriple });
}
