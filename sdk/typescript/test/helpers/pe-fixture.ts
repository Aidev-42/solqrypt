/**
 * SYNTHETIC PE32+ x64 images for the import-table tests (milestone M4.2.1b phase 3). They have a
 * valid DOS header, PE signature, COFF header, PE32+ optional header with 16 data directories, one
 * section, an import directory and optionally a delay-load import directory. They contain no code
 * and are never loaded; they only exercise scripts/pe-imports.mjs and the release packaging.
 */

/** The import names of the maintainer's accepted Windows artifact, as written in its table. */
export const ACCEPTED_ARTIFACT_IMPORTS: readonly string[] = [
  'kernel32.dll',
  'bcryptprimitives.dll',
  'api-ms-win-core-synch-l1-2-0.dll',
  'KERNEL32.dll',
  'bcrypt.dll',
  'ADVAPI32.dll',
  'ntdll.dll',
  'VCRUNTIME140.dll',
  'api-ms-win-crt-math-l1-1-0.dll',
  'api-ms-win-crt-runtime-l1-1-0.dll',
  'api-ms-win-crt-heap-l1-1-0.dll',
];

export interface PeOptions {
  readonly imports?: readonly string[];
  readonly delayImports?: readonly string[];
  /** Trailing bytes, for example a marker that makes the file unique. */
  readonly trailer?: Buffer;
}

const SECTION_RVA = 0x1000;
const SECTION_FILE = 0x200;

/** Builds the image; the layout is described in the module comment. */
export function syntheticPe({
  imports = ACCEPTED_ARTIFACT_IMPORTS,
  delayImports = [],
  trailer = Buffer.alloc(0),
}: PeOptions = {}): Buffer {
  const importTable = (imports.length + 1) * 20;
  const delayTable = delayImports.length === 0 ? 0 : (delayImports.length + 1) * 32;
  const namesStart = importTable + delayTable;
  const names: Buffer[] = [];
  const nameRvas: number[] = [];
  let cursor = namesStart;
  for (const name of [...imports, ...delayImports]) {
    nameRvas.push(SECTION_RVA + cursor);
    const bytes = Buffer.from(`${name}\0`, 'latin1');
    names.push(bytes);
    cursor += bytes.length;
  }
  const data = Buffer.alloc(cursor);
  imports.forEach((_name, index) => {
    data.writeUInt32LE(nameRvas[index] ?? 0, index * 20 + 12);
    data.writeUInt32LE(SECTION_RVA + cursor, index * 20); // OriginalFirstThunk, any in-section value
  });
  delayImports.forEach((_name, index) => {
    const at = importTable + index * 32;
    data.writeUInt32LE(1, at); // attributes: RVA-based
    data.writeUInt32LE(nameRvas[imports.length + index] ?? 0, at + 4);
  });
  Buffer.concat(names).copy(data, namesStart);

  const header = Buffer.alloc(SECTION_FILE);
  header.write('MZ', 0, 'latin1');
  header.writeUInt32LE(0x40, 0x3c);
  header.write('PE\0\0', 0x40, 'latin1');
  const coff = 0x44;
  header.writeUInt16LE(0x8664, coff); // machine x64
  header.writeUInt16LE(1, coff + 2); // one section
  header.writeUInt16LE(240, coff + 16); // optional header size: 112 + 16 * 8
  header.writeUInt16LE(0x2022, coff + 18); // DLL, executable, large address aware
  const optional = coff + 20;
  header.writeUInt16LE(0x20b, optional); // PE32+
  header.writeUInt32LE(16, optional + 108); // data directories
  header.writeUInt32LE(SECTION_RVA, optional + 112 + 8); // import directory RVA
  header.writeUInt32LE(importTable, optional + 112 + 12);
  if (delayTable > 0) {
    header.writeUInt32LE(SECTION_RVA + importTable, optional + 112 + 13 * 8);
    header.writeUInt32LE(delayTable, optional + 112 + 13 * 8 + 4);
  }
  const section = optional + 240;
  header.write('.rdata', section, 'latin1');
  header.writeUInt32LE(data.length, section + 8); // virtual size
  header.writeUInt32LE(SECTION_RVA, section + 12);
  header.writeUInt32LE(data.length, section + 16); // raw size
  header.writeUInt32LE(SECTION_FILE, section + 20);
  return Buffer.concat([header, data, trailer]);
}

/** File offsets useful for corrupting an image in tests. */
export const PE_OFFSETS = {
  lfanew: 0x3c,
  machine: 0x44,
  sectionCount: 0x46,
  optionalSize: 0x54,
  magic: 0x58,
  directoryCount: 0x58 + 108,
  importRva: 0x58 + 112 + 8,
  importSize: 0x58 + 112 + 12,
  sectionRawSize: 0x58 + 240 + 16,
  sectionRawPointer: 0x58 + 240 + 20,
  data: SECTION_FILE,
} as const;
