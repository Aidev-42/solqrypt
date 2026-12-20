/**
 * Checks the Linux native addon that `npm run build:node` wrote to sdk/typescript/native/, when
 * there is one. A release build must be stripped by GNU strip --strip-all (scripts/linux-strip.mjs):
 * no static symbol table and no DWARF, `.comment` kept, and the Node-API entry point
 * `napi_register_module_v1` still exported in the dynamic symbol table. Loading the addon and
 * using it is covered by the native backend tests.
 *
 * Skipped, with the reason in the output, on other platforms, when no addon has been built, and
 * for a debug build (recognised by its DWARF sections), which is not stripped.
 */
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const ADDON = fileURLToPath(
  new URL(`../native/solqrypt-node.${process.platform}-${process.arch}.node`, import.meta.url),
);

interface Section {
  name: string;
  type: number;
  offset: number;
  size: number;
  link: number;
}

/** Minimal reader of the section table of a 64-bit little-endian ELF file. */
function readElf(bytes: Buffer): { sections: Section[]; dynamicExports: string[] } {
  if (bytes.readUInt32BE(0) !== 0x7f454c46 || bytes[4] !== 2 || bytes[5] !== 1) {
    throw new Error('not a 64-bit little-endian ELF file');
  }
  const shoff = Number(bytes.readBigUInt64LE(0x28));
  const entrySize = bytes.readUInt16LE(0x3a);
  const count = bytes.readUInt16LE(0x3c);
  const namesIndex = bytes.readUInt16LE(0x3e);
  const raw = Array.from({ length: count }, (_, index) => {
    const base = shoff + index * entrySize;
    return {
      nameOffset: bytes.readUInt32LE(base),
      type: bytes.readUInt32LE(base + 4),
      offset: Number(bytes.readBigUInt64LE(base + 0x18)),
      size: Number(bytes.readBigUInt64LE(base + 0x20)),
      link: bytes.readUInt32LE(base + 0x28),
    };
  });
  const cString = (at: number): string => bytes.toString('latin1', at, bytes.indexOf(0, at));
  const names = raw[namesIndex];
  if (names === undefined) {
    throw new Error('no section-name table');
  }
  const sections = raw.map((section) => ({
    name: cString(names.offset + section.nameOffset),
    type: section.type,
    offset: section.offset,
    size: section.size,
    link: section.link,
  }));
  const dynamicExports: string[] = [];
  const dynsym = sections.find((section) => section.name === '.dynsym');
  const dynstr = dynsym === undefined ? undefined : sections[dynsym.link];
  if (dynsym !== undefined && dynstr !== undefined) {
    for (let at = dynsym.offset; at < dynsym.offset + dynsym.size; at += 24) {
      const nameIndex = bytes.readUInt32LE(at);
      const binding = (bytes[at + 4] ?? 0) >> 4;
      const sectionIndex = bytes.readUInt16LE(at + 6);
      if (nameIndex !== 0 && sectionIndex !== 0 && binding !== 0) {
        dynamicExports.push(cString(dynstr.offset + nameIndex));
      }
    }
  }
  return { sections, dynamicExports };
}

const applies = process.platform === 'linux' && existsSync(ADDON);

describe('the built Linux native addon', () => {
  it.skipIf(process.platform !== 'linux')(
    'is present, or the check is skipped (run npm run build:node to check it)',
    (context) => {
      if (!existsSync(ADDON)) {
        context.skip();
      }
      expect(existsSync(ADDON)).toBe(true);
    },
  );

  it.skipIf(!applies)(
    'a release build is stripped: no .symtab, .strtab or DWARF; .comment kept; entry point exported',
    (context) => {
      const { sections, dynamicExports } = readElf(readFileSync(ADDON));
      const names = sections.map((section) => section.name);
      if (names.some((name) => name.startsWith('.debug_'))) {
        // A debug build (npm run build:node -- --debug) keeps DWARF and is not stripped.
        context.skip();
      }
      expect(names).not.toContain('.symtab');
      expect(names).not.toContain('.strtab');
      expect(names.filter((name) => name.startsWith('.debug'))).toEqual([]);
      expect(names).toContain('.comment');
      expect(names).toContain('.text');
      expect(names).toContain('.rodata');
      expect(dynamicExports).toContain('napi_register_module_v1');
    },
  );
});
