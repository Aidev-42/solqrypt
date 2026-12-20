#!/usr/bin/env node
// Import-table consistency of the Windows native addon (milestone M4.2.1b phase 3, design
// sections 7.3 and 8.3). No dependencies and no external programs.
//
//   node scripts/pe-imports.mjs <file.node>
//       Prints the imported DLL names of a PE32+ x64 file and whether they equal the approved set.
//       Exit status: 0 consistent, 1 inconsistent or unreadable, 2 usage error.
//
// The runtime directory check of the SDK (sdk/typescript/src/native/windows-directory.ts,
// WINDOWS_ADDON_IMPORTS) refuses files named like the addon's non-API-set imports next to the addon.
// That table is only correct while the addon imports exactly those DLLs, so every Windows release
// platform package checks the actual import table of its addon here (make-platform-package.mjs
// --release), and a test keeps APPROVED_NON_API_SET_IMPORTS equal to the SDK's table.
//
// What is parsed, with every offset and size checked against the file before it is used:
//   - the DOS header and e_lfanew; the "PE\0\0" signature; the COFF header (machine must be x64,
//     0x8664); the optional header (magic must be PE32+, 0x20b) and its data directories;
//   - the section table, to translate RVAs to file offsets (an RVA must fall inside a section's
//     raw data);
//   - the import directory (data directory 1): 20-byte descriptors up to the all-zero terminator,
//     which must exist within the directory's declared size and within 4,096 descriptors; each
//     descriptor's name RVA must point to a NUL-terminated ASCII name of at most 255 characters
//     made of letters, digits, '.', '_' and '-';
//   - the delay-load import directory (data directory 13): 32-byte descriptors, parsed the same
//     way. Delay-loaded DLLs are included in the compared set, because they are loaded through the
//     same search order when first used. A delay-load descriptor whose attribute is not 1
//     (RVA-based) is refused as unsupported.
// Bound imports (data directory 11) only cache addresses of names already in the import directory
// and are ignored. Anything malformed, truncated or inconsistent is refused, never skipped.
//
// Comparison: names are compared case-insensitively and de-duplicated (the accepted artifact
// imports both "kernel32.dll" and "KERNEL32.dll", which the loader treats as one module). API-set
// names (api-ms-* and ext-ms-*) are resolved by the API set schema, not from files, so they are not
// part of the SDK's directory table; they are still compared, against APPROVED_API_SET_IMPORTS, so
// that any change of the import table needs a review. The set of imported names must equal the
// approved set exactly; a missing name is reported as well as an added one.

import { pathToFileURL } from 'node:url';

import { readArtifactBytes } from './native-manifest.mjs';

/** Must stay equal to WINDOWS_ADDON_IMPORTS in sdk/typescript/src/native/windows-directory.ts (tested). */
export const APPROVED_NON_API_SET_IMPORTS = [
  'advapi32.dll',
  'bcrypt.dll',
  'bcryptprimitives.dll',
  'kernel32.dll',
  'ntdll.dll',
  'vcruntime140.dll',
];

/** The API-set imports of the accepted Windows artifact (maintainer measurement). */
export const APPROVED_API_SET_IMPORTS = [
  'api-ms-win-core-synch-l1-2-0.dll',
  'api-ms-win-crt-heap-l1-1-0.dll',
  'api-ms-win-crt-math-l1-1-0.dll',
  'api-ms-win-crt-runtime-l1-1-0.dll',
];

const MAX_DESCRIPTORS = 4096;
const MAX_NAME = 255;
const NAME = /^[A-Za-z0-9._-]+$/;

export class PeFormatError extends Error {}

function fail(message) {
  throw new PeFormatError(message);
}

function u16(bytes, offset) {
  if (!Number.isSafeInteger(offset) || offset < 0 || offset + 2 > bytes.length) {
    fail(`truncated file: 2 bytes at offset ${String(offset)}`);
  }
  return bytes.readUInt16LE(offset);
}

function u32(bytes, offset) {
  if (!Number.isSafeInteger(offset) || offset < 0 || offset + 4 > bytes.length) {
    fail(`truncated file: 4 bytes at offset ${String(offset)}`);
  }
  return bytes.readUInt32LE(offset);
}

/** Section headers, validated. */
function sections(bytes, start, count) {
  const list = [];
  for (let index = 0; index < count; index += 1) {
    const header = start + index * 40;
    if (header + 40 > bytes.length) {
      fail('truncated section table');
    }
    const virtualSize = u32(bytes, header + 8);
    const virtualAddress = u32(bytes, header + 12);
    const rawSize = u32(bytes, header + 16);
    const rawPointer = u32(bytes, header + 20);
    if (rawSize > 0 && rawPointer + rawSize > bytes.length) {
      fail(`section ${String(index)} extends beyond the end of the file`);
    }
    list.push({ virtualAddress, virtualSize, rawSize, rawPointer });
  }
  return list;
}

/** File offset of `length` bytes at `rva`; the whole range must be raw data of one section. */
function offsetOf(sectionList, rva, length, what) {
  for (const section of sectionList) {
    const size = Math.max(section.virtualSize, section.rawSize);
    if (rva >= section.virtualAddress && rva < section.virtualAddress + size) {
      const delta = rva - section.virtualAddress;
      if (delta + length > section.rawSize) {
        fail(`${what} at RVA 0x${rva.toString(16)} is not backed by file data`);
      }
      return section.rawPointer + delta;
    }
  }
  return fail(`${what} at RVA 0x${rva.toString(16)} is outside every section`);
}

function readName(bytes, sectionList, rva) {
  const start = offsetOf(sectionList, rva, 1, 'an imported DLL name');
  let end = start;
  while (end < bytes.length && bytes[end] !== 0) {
    end += 1;
    if (end - start > MAX_NAME) {
      fail('an imported DLL name is longer than 255 characters');
    }
  }
  if (end >= bytes.length) {
    fail('an imported DLL name is not terminated');
  }
  offsetOf(sectionList, rva, end - start + 1, 'an imported DLL name');
  const name = bytes.toString('latin1', start, end);
  if (name === '' || !NAME.test(name)) {
    fail(`an imported DLL name has invalid characters: ${JSON.stringify(name)}`);
  }
  return name;
}

function readDescriptors(bytes, sectionList, directory, entrySize, nameOffset, kind) {
  const names = [];
  if (directory.rva === 0 && directory.size === 0) {
    return names;
  }
  const maximum = Math.min(MAX_DESCRIPTORS, Math.floor(directory.size / entrySize));
  for (let index = 0; ; index += 1) {
    if (index >= maximum) {
      fail(`the ${kind} directory has no terminating descriptor within its declared size`);
    }
    const at = offsetOf(
      sectionList,
      directory.rva + index * entrySize,
      entrySize,
      `${kind} descriptor`,
    );
    const entry = bytes.subarray(at, at + entrySize);
    if (entry.every((byte) => byte === 0)) {
      return names;
    }
    if (kind === 'delay-load import' && entry.readUInt32LE(0) !== 1) {
      fail('a delay-load import descriptor does not use RVAs (attribute 1); unsupported');
    }
    names.push(readName(bytes, sectionList, entry.readUInt32LE(nameOffset)));
  }
}

/**
 * Parses a PE32+ x64 image and returns `{ imports, delayImports }` (DLL names as written).
 * Throws PeFormatError for anything malformed, truncated, inconsistent or unsupported.
 */
export function parsePeImports(bytes) {
  if (!Buffer.isBuffer(bytes)) {
    bytes = Buffer.from(bytes);
  }
  if (bytes.length < 64 || bytes[0] !== 0x4d || bytes[1] !== 0x5a) {
    fail('not a PE file (no MZ header)');
  }
  const pe = u32(bytes, 0x3c);
  if (pe + 24 > bytes.length || bytes.toString('latin1', pe, pe + 4) !== 'PE\0\0') {
    fail('no PE signature at e_lfanew');
  }
  const machine = u16(bytes, pe + 4);
  if (machine !== 0x8664) {
    fail(`machine 0x${machine.toString(16)} is not x64 (0x8664)`);
  }
  const sectionCount = u16(bytes, pe + 6);
  const optionalSize = u16(bytes, pe + 20);
  const optional = pe + 24;
  if (optionalSize < 112 || optional + optionalSize > bytes.length) {
    fail('the optional header is truncated');
  }
  if (u16(bytes, optional) !== 0x20b) {
    fail('not a PE32+ image (optional header magic 0x20b); unsupported');
  }
  const directoryCount = u32(bytes, optional + 108);
  if (directoryCount > 16 || 112 + directoryCount * 8 > optionalSize) {
    fail('inconsistent number of data directories');
  }
  const directoryAt = (index) =>
    index < directoryCount
      ? {
          rva: u32(bytes, optional + 112 + index * 8),
          size: u32(bytes, optional + 116 + index * 8),
        }
      : { rva: 0, size: 0 };
  if (sectionCount === 0 || sectionCount > 96) {
    fail(`inconsistent number of sections (${String(sectionCount)})`);
  }
  const sectionList = sections(bytes, optional + optionalSize, sectionCount);
  const imports = readDescriptors(bytes, sectionList, directoryAt(1), 20, 12, 'import');
  const delayImports = readDescriptors(
    bytes,
    sectionList,
    directoryAt(13),
    32,
    4,
    'delay-load import',
  );
  return { imports, delayImports };
}

function isApiSet(name) {
  return /^(api|ext)-ms-/.test(name);
}

/**
 * Compares the imports of a parsed image with the approved set. Returns
 * `{ ok, names, missing, unexpected }`; `names` is the de-duplicated lower-case set.
 */
export function compareImports({ imports, delayImports }) {
  const names = [
    ...new Set([...imports, ...delayImports].map((name) => name.toLowerCase())),
  ].sort();
  const approved = [...APPROVED_NON_API_SET_IMPORTS, ...APPROVED_API_SET_IMPORTS].sort();
  const missing = approved.filter((name) => !names.includes(name));
  const unexpected = names.filter((name) => !approved.includes(name));
  return {
    ok: missing.length === 0 && unexpected.length === 0,
    names,
    nonApiSet: names.filter((name) => !isApiSet(name)),
    missing,
    unexpected,
  };
}

/** Throws unless the image's imports equal the approved set. Returns the comparison. */
export function requireApprovedImports(bytes, label) {
  let parsed;
  try {
    parsed = parsePeImports(bytes);
  } catch (error) {
    throw new Error(`${label}: the import table cannot be checked: ${error.message}`, {
      cause: error,
    });
  }
  const result = compareImports(parsed);
  if (!result.ok) {
    throw new Error(
      `${label}: the imported DLLs differ from the approved set` +
        `${result.unexpected.length > 0 ? `; not approved: ${result.unexpected.join(', ')}` : ''}` +
        `${result.missing.length > 0 ? `; missing: ${result.missing.join(', ')}` : ''}. ` +
        'The SDK directory check (WINDOWS_ADDON_IMPORTS) and this table must be reviewed together.',
    );
  }
  return result;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [file, ...rest] = process.argv.slice(2);
  if (file === undefined || rest.length > 0) {
    console.error('usage: node scripts/pe-imports.mjs <file.node>');
    process.exitCode = 2;
  } else {
    try {
      const { bytes } = readArtifactBytes(file);
      const parsed = parsePeImports(bytes);
      const result = compareImports(parsed);
      console.log(
        JSON.stringify(
          { imports: parsed.imports, delayImports: parsed.delayImports, ...result },
          null,
          2,
        ),
      );
      process.exitCode = result.ok ? 0 : 1;
    } catch (error) {
      console.error(`FAIL: ${error instanceof Error ? error.message : String(error)}`);
      process.exitCode = 1;
    }
  }
}
