/**
 * Windows dependency-directory policy (design decision D5, milestone M4.2.1b phase 3). Internal,
 * not part of the public API.
 *
 * Node.js loads an addon with `LoadLibraryExW(path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH)`, so the
 * Windows loader searches the addon's own folder first for every import that is neither already
 * loaded, a Known DLL nor an API set. A DLL placed next to the addon could therefore be loaded
 * without any verification. Before an addon is loaded on Windows, the entries of its canonical
 * directory are checked against the rules below. The check covers the addon's folder only: it is
 * not a complete protection against DLL hijacking (see the design document, section 7.5).
 *
 * This module is pure: it imports nothing and touches neither the file system nor the process.
 */

/**
 * The non-API-set DLLs that the accepted Windows addon imports, lower case. A release check
 * (`scripts/pe-imports.mjs`) compares this table with the actual import table of every Windows
 * release artifact, and a test keeps the two tables equal.
 */
export const WINDOWS_ADDON_IMPORTS: readonly string[] = [
  'advapi32.dll',
  'bcrypt.dll',
  'bcryptprimitives.dll',
  'kernel32.dll',
  'ntdll.dll',
  'vcruntime140.dll',
];

/**
 * The exact entries of a platform package directory, all regular files: each must be present and
 * nothing else is allowed (names compared exactly, as npm writes them from the package).
 */
export const PLATFORM_PACKAGE_ENTRIES: readonly string[] = [
  'LICENSE',
  'README.md',
  'package.json',
  'solqrypt-node.node',
];

/** The development addon file names that `npm run build:node` writes. */
export const DEVELOPMENT_ADDON_NAME = /^solqrypt-node\.[a-z0-9]+-[a-z0-9]+\.node$/;

/** A directory entry as listed without following symbolic links. */
export interface DirectoryEntry {
  readonly name: string;
  /** `symlink` includes Windows junctions; `other` is anything that is not a file or directory. */
  readonly kind: 'file' | 'directory' | 'symlink' | 'other';
}

/**
 * Which rules apply:
 *  - `platform-package`: the directory of an installed platform package;
 *  - `development`: `native/` of the SDK, where `npm run build:node` writes;
 *  - `explicit`: the directory of a caller's `addonPath` (application files are allowed).
 */
export type DirectoryPolicy = 'platform-package' | 'development' | 'explicit';

function isDllName(name: string): boolean {
  const lower = name.toLowerCase();
  return lower.endsWith('.dll') || WINDOWS_ADDON_IMPORTS.includes(lower);
}

/**
 * Returns the first rule the entries violate, or `undefined`. For every policy: no entry, of any
 * type, may be named like a DLL (`*.dll`, case-insensitive) or like an imported DLL. A platform
 * package must contain exactly its four regular files, none missing; the development directory only regular files
 * named like development addons. A symbolic link or junction inside a platform package or the
 * development directory is refused; the canonical location of the addon itself is what is checked.
 */
export function windowsDirectoryProblem(
  entries: readonly DirectoryEntry[],
  policy: DirectoryPolicy,
): string | undefined {
  for (const entry of entries) {
    if (isDllName(entry.name)) {
      return `it contains ${entry.name}, which the Windows loader could load as a dependency of the addon`;
    }
  }
  if (policy === 'explicit') {
    return undefined;
  }
  for (const entry of entries) {
    const allowed =
      policy === 'platform-package'
        ? PLATFORM_PACKAGE_ENTRIES.includes(entry.name)
        : DEVELOPMENT_ADDON_NAME.test(entry.name);
    if (!allowed) {
      return `it contains the unexpected entry ${entry.name}`;
    }
    if (entry.kind !== 'file') {
      return `its entry ${entry.name} is a ${entry.kind === 'symlink' ? 'symbolic link or junction' : entry.kind}, not a regular file`;
    }
  }
  if (policy === 'platform-package') {
    const missing = PLATFORM_PACKAGE_ENTRIES.filter(
      (name) => !entries.some((entry) => entry.name === name),
    );
    if (missing.length > 0) {
      return `it lacks ${missing.join(', ')}; a platform package contains exactly ${PLATFORM_PACKAGE_ENTRIES.join(', ')}`;
    }
  }
  return undefined;
}
