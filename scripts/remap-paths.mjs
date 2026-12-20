// Deterministic source-path remapping for the Rust builds of the Node.js addon and of the
// WebAssembly module (scripts/build-node-addon.mjs, scripts/build-wasm.mjs).
//
// Why: rustc embeds the path of a source file in the data of the binary (panic locations,
// `file!()`), and Cargo hands registry crates to rustc by absolute path. Without remapping, a
// shipped `.node` or `.wasm` contains the build machine's `CARGO_HOME`, which usually reveals
// the user name, and two builds in different locations differ.
//
// What: two `--remap-path-prefix` rules, with stable, non-local targets.
//
//   <workspace root>          ->  /build/solqrypt
//   <CARGO_HOME>/registry/src ->  /cargo/registry/src
//
// The source side is always derived at run time (the location of this repository, `CARGO_HOME`
// or `<home>/.cargo`); nothing machine-specific is written down. The registry rule comes last
// because rustc applies the last matching rule, so it wins if `CARGO_HOME` lies inside the
// workspace. rustc matches a prefix by path components, so the same rule covers `/` and `\`
// separators; the remainder of the path is appended to the target by rustc.
//
// How the flags reach Cargo: through `CARGO_ENCODED_RUSTFLAGS`, which Cargo consults before
// `RUSTFLAGS` and before every config file, and only ONE of these sources is ever used. The flags
// are therefore composed, never replaced:
//
//   * `CARGO_ENCODED_RUSTFLAGS` already set: the new flags are put in front of the existing ones
//     (so a user's own rules, being later, take precedence over ours);
//   * only `RUSTFLAGS` set: its words are carried over (Cargo splits it on white space) and the
//     new flags are put in front;
//   * neither set: a `rustflags` entry in a Cargo config file or in `CARGO_BUILD_RUSTFLAGS` /
//     `CARGO_TARGET_<triple>_RUSTFLAGS` would be silently ignored once the environment variable
//     exists, so the build is refused with an explicit message instead of dropping it.
//
// The refusal is deliberately conservative (fail closed). The module does not parse TOML, which
// has several spellings of the same key (`[build]` + `rustflags`, `"rustflags"`, dotted keys with
// spaces, inline tables, escape sequences inside quoted keys). Instead, a config file is treated
// as setting rustflags if, outside full-line comments, it contains the text `rustflags` in any
// letter case, a TOML escape sequence that could spell it (`\u`, `\U` or `\x` followed by hex
// digits), or a top-level `include` key (the included file is not followed); it is also refused
// if it exists but cannot be read. This can refuse a build that would have been fine (for example
// a trailing comment that mentions rustflags); it must never accept a configuration that sets
// them.
//
// A relative `CARGO_HOME` is resolved against the repository root, because that is the working
// directory of the cargo process (and therefore what Cargo itself resolves it against), not
// against the directory the script was started from.
//
// This module changes no file and runs no process. Windows has not been exercised by this module
// yet: the Windows-specific handling (drive-letter case, `\` separators) is covered by unit tests
// that use `path.win32`, not by a Windows build.

import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

/** Stable replacement for the workspace root. */
export const WORKSPACE_PREFIX = '/build/solqrypt';
/** Stable replacement for `<CARGO_HOME>/registry/src`. */
export const REGISTRY_PREFIX = '/cargo/registry/src';

/** Separator Cargo uses inside `CARGO_ENCODED_RUSTFLAGS`. */
const ENCODED_SEPARATOR = '\x1f';

/**
 * `CARGO_HOME` as Cargo resolves it: the variable if it is set and not empty, else `~/.cargo`.
 * A relative value is resolved against `base`, the working directory of the cargo process (the
 * repository root for the build scripts).
 */
export function cargoHomeDirectory(env, home = homedir(), pathApi = path, base = process.cwd()) {
  const configured = env.CARGO_HOME;
  if (typeof configured === 'string' && configured !== '') {
    return pathApi.resolve(base, configured);
  }
  return pathApi.join(home, '.cargo');
}

function toggleDriveCase(value) {
  const match = /^([A-Za-z]):/.exec(value);
  if (match === null) {
    return undefined;
  }
  const letter = match[1];
  const toggled = letter === letter.toUpperCase() ? letter.toLowerCase() : letter.toUpperCase();
  return `${toggled}${value.slice(1)}`;
}

/**
 * The `[from, to]` pairs, in the order they must be passed (the last matching rule wins).
 * `realpath` lets a symbolic link or junction be covered as well; it may throw for a directory
 * that does not exist yet, which is then ignored.
 */
export function remapPairs({
  root,
  cargoHome,
  platform = process.platform,
  pathApi = path,
  realpath = realpathSync,
}) {
  const sources = (directory, target) => {
    const candidates = [pathApi.resolve(directory)];
    try {
      candidates.push(pathApi.resolve(realpath(directory)));
    } catch {
      // The directory may not exist yet (for example a fresh CARGO_HOME): only the given path.
    }
    if (platform === 'win32') {
      for (const candidate of [...candidates]) {
        const toggled = toggleDriveCase(candidate);
        if (toggled !== undefined) {
          candidates.push(toggled);
        }
      }
    }
    return [...new Set(candidates)].map((from) => {
      if (from === pathApi.parse(from).root) {
        throw new Error(`refusing to remap the file system root "${from}"`);
      }
      return [from, target];
    });
  };
  return [
    ...sources(root, WORKSPACE_PREFIX),
    ...sources(pathApi.join(cargoHome, 'registry', 'src'), REGISTRY_PREFIX),
  ];
}

/** The rustc arguments for the given pairs. */
export function remapFlags(pairs) {
  return pairs.map(([from, to]) => `--remap-path-prefix=${from}=${to}`);
}

/**
 * Why a Cargo config file might set rustflags, or `undefined` when it cannot. Conservative by
 * design: see the top of this file.
 */
function rustflagsReason(text) {
  const code = text
    .split(/\r?\n/)
    .filter((line) => !/^[ \t]*#/.test(line))
    .join('\n');
  if (/rustflags/i.test(code)) {
    return 'it mentions rustflags';
  }
  if (/\\(?:u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|x[0-9A-Fa-f]{2})/.test(code)) {
    return 'it contains a TOML escape sequence that could spell rustflags';
  }
  if (/(^|\n)[ \t]*(?:include|"include"|'include')[ \t]*=/.test(code)) {
    return 'it includes other configuration files, which are not inspected';
  }
  return undefined;
}

/**
 * Describes every place, other than the environment variables the caller handles, where Cargo
 * could be configured with `rustflags`. Returns a list of human-readable descriptions.
 */
export function configuredRustflags({
  root,
  env,
  cargoHome,
  pathApi = path,
  exists = existsSync,
  readText = (file) => readFileSync(file, 'utf8'),
}) {
  const found = [];
  for (const name of Object.keys(env)) {
    if (/^CARGO_BUILD_RUSTFLAGS$/i.test(name) || /^CARGO_TARGET_.+_RUSTFLAGS$/i.test(name)) {
      found.push(`the environment variable ${name}`);
    }
  }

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

  for (const file of new Set(files)) {
    let text;
    try {
      if (!exists(file)) {
        continue;
      }
      text = readText(file);
    } catch {
      // A configuration file that cannot be inspected cannot be shown to be free of rustflags.
      found.push(`the Cargo configuration file ${file} (it could not be read)`);
      continue;
    }
    const reason = rustflagsReason(text);
    if (reason !== undefined) {
      found.push(`the Cargo configuration file ${file} (${reason})`);
    }
  }
  return found;
}

/**
 * Returns a copy of `env` in which `CARGO_ENCODED_RUSTFLAGS` carries `flags` in front of
 * whatever the caller already had, or throws if Cargo configuration would be dropped (see the
 * top of this file). `env` itself is not modified.
 */
export function composeRustflags({ env, flags, configured }) {
  let existing;
  if (env.CARGO_ENCODED_RUSTFLAGS !== undefined) {
    existing = env.CARGO_ENCODED_RUSTFLAGS.split(ENCODED_SEPARATOR).filter((part) => part !== '');
  } else if (env.RUSTFLAGS !== undefined) {
    existing = env.RUSTFLAGS.split(/\s+/).filter((part) => part !== '');
  } else {
    const places = configured();
    if (places.length > 0) {
      throw new Error(
        `Cargo is configured with rustflags in ${places.join(', ')}. The build scripts pass the ` +
          'source-path remapping through CARGO_ENCODED_RUSTFLAGS, which Cargo prefers to every ' +
          'configuration file, so those flags would be silently ignored. Move them into the ' +
          'RUSTFLAGS environment variable (the scripts keep and extend it) and run the build again.',
      );
    }
    existing = [];
  }
  return {
    ...env,
    CARGO_ENCODED_RUSTFLAGS: [...flags, ...existing].join(ENCODED_SEPARATOR),
  };
}

/**
 * The environment for `cargo build`: the caller's environment plus the path remapping.
 * Used by the two build scripts.
 */
export function remappedCargoEnvironment({ root, env = process.env, platform = process.platform }) {
  const cargoHome = cargoHomeDirectory(env, homedir(), path, root);
  const flags = remapFlags(remapPairs({ root, cargoHome, platform }));
  return composeRustflags({
    env,
    flags,
    configured: () => configuredRustflags({ root, env, cargoHome }),
  });
}
