/**
 * Windows PE import-table consistency (milestone M4.2.1b phase 3; scripts/pe-imports.mjs).
 *
 * The images are SYNTHETIC (test/helpers/pe-fixture.ts): valid PE32+ x64 headers and import
 * tables, no code. The maintainer's accepted Windows artifact is not available in this
 * environment; its import list (as measured by the maintainer) is reproduced in the fixture, and
 * the real artifact is checked by the maintainer with `node scripts/pe-imports.mjs <file>`.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { WINDOWS_ADDON_IMPORTS } from '../src/native/windows-directory.js';
import { ACCEPTED_ARTIFACT_IMPORTS, PE_OFFSETS, syntheticPe } from './helpers/pe-fixture.js';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const SCRIPT = join(ROOT, 'scripts', 'pe-imports.mjs');
const PACKAGE_SCRIPT = join(ROOT, 'scripts', 'make-platform-package.mjs');
const MANIFEST_SCRIPT = join(ROOT, 'scripts', 'native-manifest.mjs');

interface PeModule {
  APPROVED_NON_API_SET_IMPORTS: readonly string[];
  APPROVED_API_SET_IMPORTS: readonly string[];
  parsePeImports(bytes: Buffer): { imports: string[]; delayImports: string[] };
  compareImports(parsed: { imports: string[]; delayImports: string[] }): {
    ok: boolean;
    names: string[];
    nonApiSet: string[];
    missing: string[];
    unexpected: string[];
  };
  requireApprovedImports(bytes: Buffer, label: string): unknown;
}

let pe: PeModule;
let workspace = '';

beforeAll(async () => {
  pe = (await import(pathToFileURL(SCRIPT).href)) as PeModule;
  workspace = mkdtempSync(join(tmpdir(), 'solqrypt-pe-'));
});

afterAll(() => {
  rmSync(workspace, { recursive: true, force: true });
});

function corrupt(mutate: (bytes: Buffer) => void): Buffer {
  const bytes = syntheticPe();
  mutate(bytes);
  return bytes;
}

describe('import table parsing', () => {
  it('reads the accepted artifact layout and finds it consistent (duplicate casing de-duplicated)', () => {
    const parsed = pe.parsePeImports(syntheticPe());
    expect(parsed.imports).toEqual(ACCEPTED_ARTIFACT_IMPORTS);
    expect(parsed.delayImports).toEqual([]);
    const result = pe.compareImports(parsed);
    expect(result.ok).toBe(true);
    expect(result.nonApiSet).toEqual([...WINDOWS_ADDON_IMPORTS]);
    expect(result.names).toHaveLength(10);
  });

  it('keeps the approved non-API-set table equal to the SDK runtime directory table', () => {
    expect([...pe.APPROVED_NON_API_SET_IMPORTS]).toEqual([...WINDOWS_ADDON_IMPORTS]);
    expect(pe.APPROVED_API_SET_IMPORTS.every((name) => name.startsWith('api-ms-'))).toBe(true);
  });

  it('detects an added DLL, a removed DLL and a renamed DLL', () => {
    const added = pe.compareImports(
      pe.parsePeImports(syntheticPe({ imports: [...ACCEPTED_ARTIFACT_IMPORTS, 'user32.dll'] })),
    );
    expect(added).toMatchObject({ ok: false, unexpected: ['user32.dll'], missing: [] });
    const removed = pe.compareImports(
      pe.parsePeImports(
        syntheticPe({ imports: ACCEPTED_ARTIFACT_IMPORTS.filter((name) => name !== 'bcrypt.dll') }),
      ),
    );
    expect(removed).toMatchObject({ ok: false, missing: ['bcrypt.dll'], unexpected: [] });
    const renamed = pe.compareImports(
      pe.parsePeImports(
        syntheticPe({
          imports: ACCEPTED_ARTIFACT_IMPORTS.map((name) =>
            name === 'VCRUNTIME140.dll' ? 'VCRUNTIME140_1.dll' : name,
          ),
        }),
      ),
    );
    expect(renamed).toMatchObject({
      ok: false,
      missing: ['vcruntime140.dll'],
      unexpected: ['vcruntime140_1.dll'],
    });
  });

  it('includes delay-loaded DLLs in the comparison', () => {
    const parsed = pe.parsePeImports(syntheticPe({ delayImports: ['dbghelp.dll'] }));
    expect(parsed.delayImports).toEqual(['dbghelp.dll']);
    expect(pe.compareImports(parsed)).toMatchObject({ ok: false, unexpected: ['dbghelp.dll'] });
  });

  it('detects a changed API-set import as well', () => {
    const parsed = pe.parsePeImports(
      syntheticPe({ imports: [...ACCEPTED_ARTIFACT_IMPORTS, 'api-ms-win-crt-stdio-l1-1-0.dll'] }),
    );
    expect(pe.compareImports(parsed).unexpected).toEqual(['api-ms-win-crt-stdio-l1-1-0.dll']);
  });

  it.each<[string, () => Buffer, RegExp]>([
    ['an empty file', () => Buffer.alloc(0), /no MZ header/],
    ['no MZ header', () => corrupt((b) => b.write('ZM', 0, 'latin1')), /no MZ header/],
    [
      'e_lfanew beyond the file',
      () => corrupt((b) => b.writeUInt32LE(0xffffff, PE_OFFSETS.lfanew)),
      /no PE signature/,
    ],
    [
      'a wrong PE signature',
      () => corrupt((b) => b.write('PX', 0x40, 'latin1')),
      /no PE signature/,
    ],
    [
      'another machine (ARM64)',
      () => corrupt((b) => b.writeUInt16LE(0xaa64, PE_OFFSETS.machine)),
      /not x64/,
    ],
    [
      'a PE32 (not PE32+) image',
      () => corrupt((b) => b.writeUInt16LE(0x10b, PE_OFFSETS.magic)),
      /PE32\+/,
    ],
    [
      'an oversized optional header',
      () => corrupt((b) => b.writeUInt16LE(0xfff0, PE_OFFSETS.optionalSize)),
      /optional header is truncated/,
    ],
    [
      'too many data directories',
      () => corrupt((b) => b.writeUInt32LE(64, PE_OFFSETS.directoryCount)),
      /data directories/,
    ],
    [
      'no sections',
      () => corrupt((b) => b.writeUInt16LE(0, PE_OFFSETS.sectionCount)),
      /number of sections/,
    ],
    [
      'a section beyond the end of the file',
      () => corrupt((b) => b.writeUInt32LE(0xfffff, PE_OFFSETS.sectionRawSize)),
      /beyond the end of the file/,
    ],
    [
      'an import directory outside every section',
      () => corrupt((b) => b.writeUInt32LE(0x900000, PE_OFFSETS.importRva)),
      /outside every section/,
    ],
    [
      'an import directory without terminator',
      () => corrupt((b) => b.writeUInt32LE(40, PE_OFFSETS.importSize)),
      /no terminating descriptor/,
    ],
    [
      'a name RVA outside every section',
      () => corrupt((b) => b.writeUInt32LE(0x800000, PE_OFFSETS.data + 12)),
      /outside every section/,
    ],
    [
      'a name inside the virtual size of its section but beyond its file data',
      () =>
        corrupt((b) => {
          // The raw data now covers only the first import descriptor; the names lie beyond it.
          b.writeUInt32LE(20, PE_OFFSETS.sectionRawSize);
        }),
      /not backed by file data/,
    ],
    [
      'an unterminated name',
      () =>
        corrupt((b) => {
          b[b.length - 1] = 0x41;
        }),
      /not terminated/,
    ],
    [
      'a name with invalid characters',
      () => syntheticPe({ imports: ['kernel32.dll', 'bad name.dll'] }),
      /invalid characters/,
    ],
    ['a truncated header', () => syntheticPe().subarray(0, 0x60), /truncated|optional header/],
  ])('refuses %s', (_name, image, error) => {
    expect(() => pe.parsePeImports(image())).toThrow(error);
  });

  it('refuses a delay-load descriptor that does not use RVAs', () => {
    const bytes = syntheticPe({ delayImports: ['dbghelp.dll'] });
    const delayTable = PE_OFFSETS.data + (ACCEPTED_ARTIFACT_IMPORTS.length + 1) * 20;
    bytes.writeUInt32LE(0, delayTable);
    expect(() => pe.parsePeImports(bytes)).toThrow(/attribute 1/);
  });
});

describe('command line', () => {
  it('reports a consistent image with exit status 0 and an inconsistent one with 1', () => {
    const good = join(workspace, 'good.node');
    writeFileSync(good, syntheticPe());
    const ok = spawnSync(process.execPath, [SCRIPT, good], { encoding: 'utf8' });
    expect(ok.status, ok.stderr).toBe(0);
    expect((JSON.parse(ok.stdout) as { ok: boolean }).ok).toBe(true);
    const bad = join(workspace, 'bad.node');
    writeFileSync(bad, syntheticPe({ imports: [...ACCEPTED_ARTIFACT_IMPORTS, 'user32.dll'] }));
    expect(spawnSync(process.execPath, [SCRIPT, bad], { encoding: 'utf8' }).status).toBe(1);
    expect(spawnSync(process.execPath, [SCRIPT], { encoding: 'utf8' }).status).toBe(2);
  });
});

describe('Windows release platform packaging', () => {
  function releaseManifestFor(windowsAddon: string, name: string): string {
    const linux = join(workspace, `${name}-linux.node`);
    writeFileSync(linux, '\u007fELF synthetic fixture');
    const out = join(workspace, `${name}.json`);
    const result = spawnSync(
      process.execPath,
      [
        MANIFEST_SCRIPT,
        'generate',
        '--channel',
        'release',
        '--target',
        `linux-x64-gnu=${linux}`,
        '--target',
        `win32-x64-msvc=${windowsAddon}`,
        '--out',
        out,
      ],
      { encoding: 'utf8' },
    );
    expect(result.status, result.stderr).toBe(0);
    return out;
  }

  function packageFor(addon: string, manifest: string, out: string) {
    return spawnSync(
      process.execPath,
      [
        PACKAGE_SCRIPT,
        '--target',
        'win32-x64-msvc',
        '--addon',
        addon,
        '--manifest',
        manifest,
        '--release',
        '--out',
        out,
      ],
      { encoding: 'utf8' },
    );
  }

  it('accepts a release addon with the approved imports', () => {
    const addon = join(workspace, 'approved.node');
    writeFileSync(addon, syntheticPe({ trailer: Buffer.from('approved') }));
    const out = join(workspace, 'out-approved');
    const result = packageFor(addon, releaseManifestFor(addon, 'approved'), out);
    expect(result.status, result.stderr).toBe(0);
    expect(readdirSync(out)).toEqual(['sdk-native-win32-x64-msvc']);
  });

  it('refuses a release addon that imports an unapproved DLL, and writes no package', () => {
    const addon = join(workspace, 'unapproved.node');
    writeFileSync(
      addon,
      syntheticPe({
        imports: [...ACCEPTED_ARTIFACT_IMPORTS, 'version.dll'],
        trailer: Buffer.from('x'),
      }),
    );
    const out = join(workspace, 'out-unapproved');
    const result = packageFor(addon, releaseManifestFor(addon, 'unapproved'), out);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('not approved: version.dll');
    expect(existsSync(out) ? readdirSync(out) : []).toEqual([]);
  });

  it('refuses a release addon whose import table is malformed', () => {
    const addon = join(workspace, 'malformed.node');
    const bytes = syntheticPe({ trailer: Buffer.from('m') });
    bytes.writeUInt32LE(40, PE_OFFSETS.importSize);
    writeFileSync(addon, bytes);
    const out = join(workspace, 'out-malformed');
    const result = packageFor(addon, releaseManifestFor(addon, 'malformed'), out);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('the import table cannot be checked');
    expect(existsSync(out) ? readdirSync(out) : []).toEqual([]);
  });

  it('the pinned digest is what is checked: the manifest still pins the exact bytes', () => {
    const addon = join(workspace, 'pinned.node');
    writeFileSync(addon, syntheticPe({ trailer: Buffer.from('pinned') }));
    const manifest = releaseManifestFor(addon, 'pinned');
    const pinned = createHash('sha256')
      .update(syntheticPe({ trailer: Buffer.from('pinned') }))
      .digest('hex');
    expect(readFileSync(manifest, 'utf8')).toContain(`"sha256": "${pinned}"`);
  });
});
