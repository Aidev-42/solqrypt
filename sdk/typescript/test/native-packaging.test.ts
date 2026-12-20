/**
 * Packaging integration of the native integrity manifest (milestone M4.2.1b phase 2):
 *
 *   - the scripts' manifest validator (scripts/native-manifest.mjs, validateManifestBytes) gives
 *     the same verdict as the SDK validator (src/native/integrity.ts, parseManifest) on a corpus
 *     of valid and invalid manifests;
 *   - the explicit private test-packing workflow (scripts/private-test-pack.mjs) packs a local
 *     manifest, refuses a release manifest, and verifies the tarball it produced.
 *
 * The SDK packed here is a small SYNTHETIC package directory (placeholder dist and wasm files, a
 * manifest generated from fixture files): it exercises the packing workflow, not the SDK itself,
 * which scripts/test-packed-consumer.mjs and scripts/test-native-packages.mjs cover.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { parseManifest } from '../src/native/integrity.js';

const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const SCRIPTS = join(ROOT, 'scripts');
const VERSION = '0.1.0';

interface ManifestModule {
  validateManifestBytes(
    bytes: Uint8Array,
    expected?: { sdkVersion?: string; channel?: string },
  ): { ok: true; manifest: unknown } | { ok: false; problem: string };
  buildManifest(options: {
    sdkVersion: string;
    channel: string;
    targets: { id: string; file: string }[];
  }): unknown;
  serializeManifest(manifest: unknown): string;
}

interface PackModule {
  PRIVATE_TEST_SUFFIX: string;
  packPrivateTestSdk(options: {
    sdkDirectory: string;
    destination: string;
    npmCli: string;
    run?: typeof spawnSync;
  }): { tarball: string; listing: string[]; manifest: { channel: string } };
}

let generator: ManifestModule;
let packing: PackModule;
let workspace = '';
let release = '';
let local = '';

function fixtureManifest(channel: 'release' | 'local', marker = ''): string {
  const linux = join(workspace, `linux${marker}.node`);
  const windows = join(workspace, `win${marker}.node`);
  writeFileSync(linux, `\u007fELF synthetic fixture${marker}`);
  writeFileSync(windows, `MZ synthetic fixture${marker}`);
  return generator.serializeManifest(
    generator.buildManifest({
      sdkVersion: VERSION,
      channel,
      targets:
        channel === 'release'
          ? [
              { id: 'linux-x64-gnu', file: linux },
              { id: 'win32-x64-msvc', file: windows },
            ]
          : [{ id: 'linux-x64-gnu', file: linux }],
    }),
  );
}

beforeAll(async () => {
  generator = (await import(
    pathToFileURL(join(SCRIPTS, 'native-manifest.mjs')).href
  )) as ManifestModule;
  packing = (await import(
    pathToFileURL(join(SCRIPTS, 'private-test-pack.mjs')).href
  )) as PackModule;
  workspace = mkdtempSync(join(tmpdir(), 'solqrypt-packaging-'));
  release = fixtureManifest('release');
  local = fixtureManifest('local');
});

afterAll(() => {
  rmSync(workspace, { recursive: true, force: true });
});

describe('the scripts validator agrees with the SDK validator', () => {
  const edit = (text: string, from: string | RegExp, to: string) => text.replace(from, to);
  const corpus = (): [string, Buffer][] => {
    const value = JSON.parse(release) as {
      targets: Record<string, unknown>[];
      [key: string]: unknown;
    };
    const first = (copy: typeof value): Record<string, unknown> => {
      const entry = copy.targets[0];
      if (entry === undefined) {
        throw new Error('the fixture manifest has no target');
      }
      return entry;
    };
    const reserialize = (mutate: (copy: typeof value) => void) => {
      const copy = JSON.parse(release) as typeof value;
      mutate(copy);
      return Buffer.from(`${JSON.stringify(copy, null, 2)}\n`);
    };
    return [
      ['release', Buffer.from(release)],
      ['local', Buffer.from(local)],
      ['empty', Buffer.alloc(0)],
      ['oversized', Buffer.alloc(16_385, 0x20)],
      ['byte-order mark', Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(release)])],
      [
        'invalid UTF-8',
        Buffer.concat([Buffer.from(release.slice(0, 20)), Buffer.from([0xc3, 0x28])]),
      ],
      ['CRLF', Buffer.from(release.replaceAll('\n', '\r\n'))],
      ['no final newline', Buffer.from(release.slice(0, -1))],
      ['tab indentation', Buffer.from(release.replaceAll('  ', '\t'))],
      ['escaped character', Buffer.from(edit(release, '"sha256",', '"sha\\u0032\\u00356",'))],
      [
        'duplicate key',
        Buffer.from(
          edit(release, '"channel": "release",', '"channel": "local",\n  "channel": "release",'),
        ),
      ],
      [
        'reordered keys',
        (() => {
          const { schema, ...rest } = value;
          return Buffer.from(`${JSON.stringify({ ...rest, schema }, null, 2)}\n`);
        })(),
      ],
      [
        'extra field',
        reserialize((copy) => {
          copy['extra'] = 1;
        }),
      ],
      [
        'missing field',
        reserialize((copy) => {
          delete copy['algorithm'];
        }),
      ],
      [
        'entry extra field',
        reserialize((copy) => {
          first(copy)['extra'] = 1;
        }),
      ],
      [
        'uppercase digest',
        reserialize((copy) => {
          const entry = first(copy);
          entry['sha256'] = String(entry['sha256']).toUpperCase();
        }),
      ],
      [
        'short digest',
        reserialize((copy) => {
          first(copy)['sha256'] = 'abc';
        }),
      ],
      [
        'size zero',
        reserialize((copy) => {
          first(copy)['size'] = 0;
        }),
      ],
      [
        'fractional size',
        reserialize((copy) => {
          first(copy)['size'] = 1.5;
        }),
      ],
      [
        'size above bound',
        reserialize((copy) => {
          first(copy)['size'] = 67_108_865;
        }),
      ],
      [
        'size as string',
        reserialize((copy) => {
          first(copy)['size'] = '10';
        }),
      ],
      [
        'unsorted targets',
        reserialize((copy) => {
          copy.targets.reverse();
        }),
      ],
      [
        'duplicate target',
        reserialize((copy) => {
          copy.targets[1] = first(copy);
        }),
      ],
      [
        'incomplete release',
        reserialize((copy) => {
          copy.targets.pop();
        }),
      ],
      [
        'local with two targets',
        reserialize((copy) => {
          copy['channel'] = 'local';
        }),
      ],
      [
        'unknown target',
        reserialize((copy) => {
          first(copy)['id'] = 'darwin-arm64';
        }),
      ],
      [
        'wrong package name',
        reserialize((copy) => {
          first(copy)['packageName'] = '@evil/pkg';
        }),
      ],
      [
        'wrong file',
        reserialize((copy) => {
          first(copy)['file'] = 'other.node';
        }),
      ],
      [
        'unknown schema',
        reserialize((copy) => {
          copy['schema'] = 'solqrypt-native-integrity/2';
        }),
      ],
      [
        'unknown algorithm',
        reserialize((copy) => {
          copy['algorithm'] = 'sha512';
        }),
      ],
      [
        'unknown channel',
        reserialize((copy) => {
          copy['channel'] = 'beta';
        }),
      ],
      [
        'invalid version',
        reserialize((copy) => {
          copy['sdkVersion'] = ' 0.1.0';
        }),
      ],
      [
        'other version',
        reserialize((copy) => {
          copy['sdkVersion'] = '0.1.1';
        }),
      ],
      ['array', Buffer.from('[]\n')],
      ['null', Buffer.from('null\n')],
    ];
  };

  it.each([
    [{ sdkVersion: VERSION }],
    [{ sdkVersion: VERSION, channel: 'release' as const }],
    [{ sdkVersion: VERSION, channel: 'local' as const }],
  ])('same verdict for every corpus entry with %j', (expected) => {
    const verdicts = corpus().map(([name, bytes]) => {
      const script = generator.validateManifestBytes(bytes, expected).ok;
      const sdk = parseManifest(bytes, expected).ok;
      return { name, script, sdk };
    });
    expect(verdicts.filter((verdict) => verdict.script !== verdict.sdk)).toEqual([]);
    // The corpus holds accepted and rejected inputs for every expectation.
    expect(verdicts.some((verdict) => verdict.sdk)).toBe(true);
    expect(verdicts.filter((verdict) => !verdict.sdk).length).toBeGreaterThan(25);
  });
});

describe('explicit private test packing', () => {
  function npmCli(): string {
    const configured = process.env['npm_execpath'];
    if (configured === undefined || configured === '' || !existsSync(configured)) {
      throw new Error(
        'Cannot locate the npm CLI: npm_execpath is not set or does not exist. Run the tests ' +
          'through npm (for example `npm test`). These tests are not skipped.',
      );
    }
    return configured;
  }

  /** A synthetic SDK package directory with the given manifest text (or none). */
  function sdkDirectory(name: string, manifest: string | undefined): string {
    const directory = join(workspace, name);
    mkdirSync(join(directory, 'dist'), { recursive: true });
    mkdirSync(join(directory, 'wasm'), { recursive: true });
    writeFileSync(
      join(directory, 'package.json'),
      `${JSON.stringify(
        {
          name: '@solqrypt/sdk',
          version: VERSION,
          private: true,
          type: 'module',
          files: [
            'dist',
            'native-integrity.json',
            'wasm/solqrypt_wasm.js',
            'wasm/solqrypt_wasm_bg.wasm',
          ],
          // Stands in for the release prepack check: it must not run during test packing.
          scripts: { prepack: 'node -e "process.exit(7)"' },
        },
        null,
        2,
      )}\n`,
    );
    for (const file of ['index.js', 'node.js', 'wasm.js']) {
      writeFileSync(join(directory, 'dist', file), 'export {};\n');
    }
    writeFileSync(join(directory, 'wasm', 'solqrypt_wasm.js'), 'export {};\n');
    writeFileSync(
      join(directory, 'wasm', 'solqrypt_wasm_bg.wasm'),
      Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
    );
    if (manifest !== undefined) {
      writeFileSync(join(directory, 'native-integrity.json'), manifest);
    }
    return directory;
  }

  function destination(name: string): string {
    const directory = join(workspace, `${name}-out`);
    mkdirSync(directory, { recursive: true });
    return directory;
  }

  it('packs a local manifest without running the release prepack, names and verifies the tarball', () => {
    const out = destination('ok');
    const packed = packing.packPrivateTestSdk({
      sdkDirectory: sdkDirectory('ok', local),
      destination: out,
      npmCli: npmCli(),
    });
    expect(packed.tarball.endsWith(packing.PRIVATE_TEST_SUFFIX)).toBe(true);
    expect(readdirSync(out).filter((name) => name.endsWith('.tgz'))).toHaveLength(1);
    expect(packed.listing).toContain('native-integrity.json');
    expect(packed.manifest.channel).toBe('local');
  }, 30_000);

  it.each<[string, string | undefined, RegExp]>([
    ['a release manifest', 'release', /channel is release, but local is required/],
    ['a missing manifest', undefined, /missing: native-integrity\.json/],
    ['a manifest for another version', 'other-version', /not for 0\.1\.0/],
  ])('refuses %s before packing', (name, kind, expected) => {
    const manifest =
      kind === 'release'
        ? release
        : kind === 'other-version'
          ? local.replace('"sdkVersion": "0.1.0"', '"sdkVersion": "0.2.0"')
          : undefined;
    const slug = name.replaceAll(' ', '-');
    const out = destination(slug);
    expect(() =>
      packing.packPrivateTestSdk({
        sdkDirectory: sdkDirectory(slug, manifest),
        destination: out,
        npmCli: npmCli(),
      }),
    ).toThrow(expected);
    expect(readdirSync(out)).toEqual([]);
  });

  // Review finding P2-F01 (revision 2): npm pack runs in an isolated staging directory, and the
  // verified tarball is published under its private name without replacing any file.
  const sha256 = (file: string): string =>
    createHash('sha256').update(readFileSync(file)).digest('hex');
  const packedManifestChannel = (tarball: string): string => {
    const text = spawnSync('tar', ['-xzOf', tarball, 'package/native-integrity.json'], {
      encoding: 'utf8',
    }).stdout;
    return (JSON.parse(text) as { channel: string }).channel;
  };

  it('P2-F01: never overwrites a release tarball already in the destination', () => {
    const directory = sdkDirectory('f01-release', release);
    const out = destination('f01-release');
    // A tarball with npm's plain file name and a release manifest inside, packed offline.
    const plain = spawnSync(
      process.execPath,
      [npmCli(), 'pack', '--ignore-scripts', '--offline', '--pack-destination', out],
      { cwd: directory, encoding: 'utf8' },
    );
    expect(plain.status, plain.stderr).toBe(0);
    const releaseTarball = join(out, 'solqrypt-sdk-0.1.0.tgz');
    const before = sha256(releaseTarball);
    writeFileSync(join(directory, 'native-integrity.json'), local);

    const packed = packing.packPrivateTestSdk({
      sdkDirectory: directory,
      destination: out,
      npmCli: npmCli(),
    });
    expect(sha256(releaseTarball)).toBe(before);
    expect(packedManifestChannel(releaseTarball)).toBe('release');
    expect(packedManifestChannel(packed.tarball)).toBe('local');
    expect(readdirSync(out).sort()).toEqual([
      'solqrypt-sdk-0.1.0-private-test-local.tgz',
      'solqrypt-sdk-0.1.0.tgz',
    ]);
  }, 30_000);

  it('P2-F01: never overwrites an existing private test tarball, and leaves nothing behind', () => {
    const directory = sdkDirectory('f01-twice', local);
    const out = destination('f01-twice');
    const first = packing.packPrivateTestSdk({
      sdkDirectory: directory,
      destination: out,
      npmCli: npmCli(),
    });
    const before = sha256(first.tarball);
    writeFileSync(join(directory, 'native-integrity.json'), fixtureManifest('local', '-second'));
    let packs = 0;
    expect(() =>
      packing.packPrivateTestSdk({
        sdkDirectory: directory,
        destination: out,
        npmCli: npmCli(),
        run: ((command: string, args: readonly string[], options: object) => {
          if (args.includes('pack')) {
            packs += 1;
          }
          return spawnSync(command, args, options);
        }) as typeof spawnSync,
      }),
    ).toThrow(/refusing to overwrite an existing private test package/);
    // Refused before npm runs at all.
    expect(packs).toBe(0);
    expect(sha256(first.tarball)).toBe(before);
    expect(readdirSync(out)).toEqual(['solqrypt-sdk-0.1.0-private-test-local.tgz']);
  });

  it('P2-F01: a failed verification publishes nothing, removes its staging and keeps other files', () => {
    const directory = sdkDirectory('f01-failed', local);
    const out = destination('f01-failed');
    writeFileSync(join(out, 'unrelated.txt'), 'kept');
    const other = fixtureManifest('local', '-f01-other');
    expect(() =>
      packing.packPrivateTestSdk({
        sdkDirectory: directory,
        destination: out,
        npmCli: npmCli(),
        run: ((command: string, args: readonly string[], options: object) => {
          if (args.includes('pack')) {
            writeFileSync(join(directory, 'native-integrity.json'), other);
          }
          return spawnSync(command, args, options);
        }) as typeof spawnSync,
      }),
    ).toThrow(/differs from the SDK's native-integrity\.json/);
    expect(readdirSync(out)).toEqual(['unrelated.txt']);
    expect(readFileSync(join(out, 'unrelated.txt'), 'utf8')).toBe('kept');
  });

  it('P2-F01: a private tarball created concurrently is kept, not replaced', () => {
    const directory = sdkDirectory('f01-race', local);
    const out = destination('f01-race');
    const target = join(out, 'solqrypt-sdk-0.1.0-private-test-local.tgz');
    expect(() =>
      packing.packPrivateTestSdk({
        sdkDirectory: directory,
        destination: out,
        npmCli: npmCli(),
        run: ((command: string, args: readonly string[], options: object) => {
          if (args.includes('pack')) {
            // Another run publishes the same name while this one is packing.
            writeFileSync(target, 'created by another run');
          }
          return spawnSync(command, args, options);
        }) as typeof spawnSync,
      }),
    ).toThrow(/refusing to overwrite an existing private test package/);
    expect(readFileSync(target, 'utf8')).toBe('created by another run');
    expect(readdirSync(out)).toEqual(['solqrypt-sdk-0.1.0-private-test-local.tgz']);
  });

  it('detects a manifest that changed between the check and the pack', () => {
    const directory = sdkDirectory('changed', local);
    const other = fixtureManifest('local', '-other');
    expect(() =>
      packing.packPrivateTestSdk({
        sdkDirectory: directory,
        destination: destination('changed'),
        npmCli: npmCli(),
        run: ((command: string, args: readonly string[], options: object) => {
          if (args.includes('pack')) {
            writeFileSync(join(directory, 'native-integrity.json'), other);
          }
          return spawnSync(command, args, options);
        }) as typeof spawnSync,
      }),
    ).toThrow(/differs from the SDK's native-integrity\.json/);
  });

  it('refuses a tarball whose package.json is not private', () => {
    const directory = sdkDirectory('public', local);
    expect(() =>
      packing.packPrivateTestSdk({
        sdkDirectory: directory,
        destination: destination('public'),
        npmCli: npmCli(),
        run: ((command: string, args: readonly string[], options: object) => {
          if (args.includes('pack')) {
            const manifest = JSON.parse(readFileSync(join(directory, 'package.json'), 'utf8')) as {
              private: boolean;
            };
            manifest.private = false;
            writeFileSync(join(directory, 'package.json'), JSON.stringify(manifest));
          }
          return spawnSync(command, args, options);
        }) as typeof spawnSync,
      }),
    ).toThrow(/is not marked private/);
  });
});
