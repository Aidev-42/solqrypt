/**
 * Tests of the native integrity manifest validator (src/native/integrity.ts), milestone M4.2.1b
 * phase 1. Every case runs the real `parseManifest` on bytes; nothing is reimplemented here.
 * Valid manifests are produced with the module's own `serializeManifest` and then altered at
 * the byte or text level, so each negative case differs from a valid manifest in one way only.
 * The generator script is tested in native-manifest.test.ts.
 */
import { describe, expect, it } from 'vitest';

import {
  INTEGRITY_TARGETS,
  MANIFEST_ALGORITHM,
  MANIFEST_SCHEMA,
  MAX_ARTIFACT_BYTES,
  MAX_MANIFEST_BYTES,
  parseManifest,
  serializeManifest,
  type IntegrityEntry,
  type IntegrityManifest,
  type ManifestChannel,
} from '../src/native/integrity.js';
import { NATIVE_ADDON_FILE, NATIVE_TARGETS } from '../src/native/resolve.js';

const VERSION = '0.1.0';
const LINUX: IntegrityEntry = {
  id: 'linux-x64-gnu',
  packageName: '@solqrypt/sdk-native-linux-x64-gnu',
  file: 'solqrypt-node.node',
  size: 1_431_984,
  sha256: '2a0ad4ce9bed65dd7cb15e830792bb6c232b33c23f80709c1665493679196233',
};
const WINDOWS: IntegrityEntry = {
  id: 'win32-x64-msvc',
  packageName: '@solqrypt/sdk-native-win32-x64-msvc',
  file: 'solqrypt-node.node',
  size: 1_354_752,
  sha256: 'e4115b5657c860a0f62e07853d5b30f31785e37c32ef8cf61fc64543fbc0ad97',
};

function manifest(
  channel: ManifestChannel,
  targets: readonly IntegrityEntry[],
  sdkVersion = VERSION,
): IntegrityManifest {
  return { schema: MANIFEST_SCHEMA, sdkVersion, channel, algorithm: MANIFEST_ALGORITHM, targets };
}

const RELEASE_TEXT = serializeManifest(manifest('release', [LINUX, WINDOWS]));
const LOCAL_TEXT = serializeManifest(manifest('local', [LINUX]));

const bytes = (text: string): Uint8Array => new TextEncoder().encode(text);

function parse(
  input: string | Uint8Array,
  expected: { sdkVersion?: string; channel?: ManifestChannel } = {},
) {
  const data = typeof input === 'string' ? bytes(input) : input;
  return parseManifest(data, {
    sdkVersion: expected.sdkVersion ?? VERSION,
    ...(expected.channel === undefined ? {} : { channel: expected.channel }),
  });
}

function problemOf(input: string | Uint8Array, expected = {}): string {
  const result = parse(input, expected);
  if (result.ok) {
    throw new Error('expected the manifest to be rejected');
  }
  return result.problem;
}

/** Replaces exactly one occurrence, so every negative case changes only what it says. */
function replaceOnce(text: string, from: string, to: string): string {
  const index = text.indexOf(from);
  if (index === -1 || text.includes(from, index + 1)) {
    throw new Error(`fixture: ${from} must occur exactly once`);
  }
  return text.slice(0, index) + to + text.slice(index + from.length);
}

describe('supported targets', () => {
  it('are derived from the SDK platform table, sorted by id', () => {
    expect(INTEGRITY_TARGETS).toEqual([
      {
        id: 'linux-x64-gnu',
        packageName: '@solqrypt/sdk-native-linux-x64-gnu',
        file: 'solqrypt-node.node',
      },
      {
        id: 'win32-x64-msvc',
        packageName: '@solqrypt/sdk-native-win32-x64-msvc',
        file: 'solqrypt-node.node',
      },
    ]);
    expect(INTEGRITY_TARGETS.map((target) => target.packageName).sort()).toEqual(
      NATIVE_TARGETS.map((target) => target.packageName).sort(),
    );
    expect(new Set(INTEGRITY_TARGETS.map((target) => target.file))).toEqual(
      new Set([NATIVE_ADDON_FILE]),
    );
  });

  it('use the documented limits', () => {
    expect(MAX_MANIFEST_BYTES).toBe(16_384);
    expect(MAX_ARTIFACT_BYTES).toBe(64 * 1024 * 1024);
  });
});

describe('valid manifests', () => {
  it('accepts a canonical release manifest with every supported target', () => {
    const result = parse(RELEASE_TEXT, { channel: 'release' });
    expect(result).toEqual({ ok: true, manifest: manifest('release', [LINUX, WINDOWS]) });
  });

  it.each([LINUX, WINDOWS])('accepts a canonical local manifest for $id', (entry) => {
    const text = serializeManifest(manifest('local', [entry]));
    expect(parse(text, { channel: 'local' })).toEqual({
      ok: true,
      manifest: manifest('local', [entry]),
    });
  });

  it('has exactly one canonical form: two-space indentation, LF and one final newline', () => {
    expect(LOCAL_TEXT).toBe(
      [
        '{',
        '  "schema": "solqrypt-native-integrity/1",',
        '  "sdkVersion": "0.1.0",',
        '  "channel": "local",',
        '  "algorithm": "sha256",',
        '  "targets": [',
        '    {',
        '      "id": "linux-x64-gnu",',
        '      "packageName": "@solqrypt/sdk-native-linux-x64-gnu",',
        '      "file": "solqrypt-node.node",',
        '      "size": 1431984,',
        '      "sha256": "2a0ad4ce9bed65dd7cb15e830792bb6c232b33c23f80709c1665493679196233"',
        '    }',
        '  ]',
        '}',
        '',
      ].join('\n'),
    );
  });

  it('accepts the size limits exactly at their bounds', () => {
    for (const size of [1, MAX_ARTIFACT_BYTES]) {
      expect(parse(serializeManifest(manifest('local', [{ ...LINUX, size }]))).ok).toBe(true);
    }
  });
});

describe('channel rules', () => {
  it('rejects a release manifest that lacks a supported target', () => {
    expect(problemOf(serializeManifest(manifest('release', [LINUX])))).toMatch(
      /release manifest must contain exactly the targets linux-x64-gnu, win32-x64-msvc; it contains linux-x64-gnu$/,
    );
  });

  it('rejects a release manifest without targets', () => {
    expect(problemOf(serializeManifest(manifest('release', [])))).toMatch(/it contains none/);
  });

  it('rejects a duplicated target', () => {
    expect(problemOf(serializeManifest(manifest('release', [LINUX, LINUX])))).toMatch(
      /same target more than once/,
    );
  });

  it('rejects targets that are not in canonical (sorted) order', () => {
    expect(problemOf(serializeManifest(manifest('release', [WINDOWS, LINUX])))).toMatch(
      /not sorted by id/,
    );
  });

  it('rejects a local manifest with more than one target', () => {
    expect(problemOf(serializeManifest(manifest('local', [LINUX, WINDOWS])))).toMatch(
      /local manifest must contain exactly one target; it contains 2/,
    );
  });

  it('rejects a local manifest without targets', () => {
    expect(problemOf(serializeManifest(manifest('local', [])))).toMatch(/it contains 0/);
  });

  it('never accepts a local manifest where a release manifest is required', () => {
    expect(problemOf(LOCAL_TEXT, { channel: 'release' })).toMatch(
      /channel is local, but release is required/,
    );
  });

  it('rejects a release manifest where a local one is required', () => {
    expect(problemOf(RELEASE_TEXT, { channel: 'local' })).toMatch(
      /channel is release, but local is required/,
    );
  });
});

describe('field values', () => {
  it.each([
    [
      'unknown schema',
      '"solqrypt-native-integrity/1"',
      '"solqrypt-native-integrity/2"',
      /unknown schema/,
    ],
    ['unknown algorithm', '"algorithm": "sha256"', '"algorithm": "sha512"', /unknown algorithm/],
    [
      'algorithm in another case',
      '"algorithm": "sha256"',
      '"algorithm": "SHA256"',
      /unknown algorithm/,
    ],
    ['unknown channel', '"local"', '"development"', /unknown channel/],
    ['channel in another case', '"local"', '"Local"', /unknown channel/],
    ['unknown target id', '"linux-x64-gnu"', '"linux-arm64-gnu"', /not a supported target/],
    ['musl target id', '"linux-x64-gnu"', '"linux-x64-musl"', /not a supported target/],
    [
      'wrong package name',
      '"@solqrypt/sdk-native-linux-x64-gnu"',
      '"@solqrypt/sdk-native-win32-x64-msvc"',
      /packageName must be @solqrypt\/sdk-native-linux-x64-gnu/,
    ],
    [
      'wrong binary file name',
      '"solqrypt-node.node"',
      '"solqrypt.node"',
      /file must be solqrypt-node\.node/,
    ],
    ['sdkVersion that is a range', '"0.1.0"', '"^0.1.0"', /sdkVersion is missing or not a valid/],
    ['empty sdkVersion', '"0.1.0"', '""', /sdkVersion is missing or not a valid/],
    ['sdkVersion with a space', '"0.1.0"', '"0.1.0 "', /sdkVersion is missing or not a valid/],
    ['sdkVersion that is a number', '"0.1.0"', '1', /sdkVersion is missing or not a valid/],
  ])('rejects %s', (_name, from, to, expected) => {
    expect(problemOf(replaceOnce(LOCAL_TEXT, from, to))).toMatch(expected);
  });

  it('compares the SDK version exactly, without ranges or normalisation', () => {
    for (const running of ['0.1.1', '0.1', '0.1.0-rc.1', 'v0.1.0', '0.1.00']) {
      expect(problemOf(LOCAL_TEXT, { sdkVersion: running })).toMatch(
        new RegExp(
          `for SDK version 0\\.1\\.0, but this SDK is version ${running.replace(/\./g, '\\.')}$`,
        ),
      );
    }
    const other = serializeManifest(manifest('local', [LINUX], '0.2.0'));
    expect(problemOf(other)).toMatch(/for SDK version 0\.2\.0, but this SDK is version 0\.1\.0/);
  });

  it.each([
    ['zero', '1431984', '0'],
    ['negative', '1431984', '-1431984'],
    ['fractional', '1431984', '1431984.5'],
    ['above 64 MiB', '1431984', String(MAX_ARTIFACT_BYTES + 1)],
    ['an unsafe integer', '1431984', '9007199254740993'],
    ['a string', '1431984', '"1431984"'],
    ['null', '1431984', 'null'],
  ])('rejects a size that is %s', (_name, from, to) => {
    expect(problemOf(replaceOnce(LOCAL_TEXT, from, to))).toMatch(
      /size must be an integer from 1 to 67108864/,
    );
  });

  const DIGEST = LINUX.sha256;
  it.each([
    ['63 characters', DIGEST.slice(0, 63)],
    ['65 characters', `${DIGEST}0`],
    ['upper case', DIGEST.toUpperCase()],
    ['one upper-case character', `A${DIGEST.slice(1)}`],
    ['a non-hexadecimal character', `g${DIGEST.slice(1)}`],
    ['surrounding whitespace', ` ${DIGEST.slice(1)}`],
    ['empty', ''],
  ])('rejects a digest with %s', (_name, digest) => {
    expect(problemOf(replaceOnce(LOCAL_TEXT, `"${DIGEST}"`, JSON.stringify(digest)))).toMatch(
      /sha256 must be exactly 64 lowercase hexadecimal characters/,
    );
  });
});

describe('structure', () => {
  it.each([
    [
      'an unknown top-level field',
      '"algorithm": "sha256",',
      '"algorithm": "sha256",\n  "note": "x",',
      /unknown field\(s\): note/,
    ],
    [
      'an unknown entry field',
      '"file": "solqrypt-node.node",',
      '"file": "solqrypt-node.node",\n      "url": "x",',
      /targets\[0\] has unknown field\(s\): url/,
    ],
    [
      'a missing top-level field',
      '  "algorithm": "sha256",\n',
      '',
      /missing field\(s\): algorithm/,
    ],
    [
      'a missing entry field',
      '      "size": 1431984,\n',
      '',
      /targets\[0\] is missing field\(s\): size/,
    ],
  ])('rejects %s', (_name, from, to, expected) => {
    expect(problemOf(replaceOnce(LOCAL_TEXT, from, to))).toMatch(expected);
  });

  it.each([
    ['a JSON array', '[]', /not a JSON object/],
    ['JSON null', 'null', /not a JSON object/],
    ['a JSON string', '"manifest"', /not a JSON object/],
    [
      'targets as an object',
      LOCAL_TEXT.replace(/"targets": \[[\s\S]*\]\n\}/, '"targets": {}\n}'),
      /targets is not an array/,
    ],
    [
      'a target that is not an object',
      LOCAL_TEXT.replace(/"targets": \[[\s\S]*\]\n\}/, '"targets": [1]\n}'),
      /targets\[0\] is not an object/,
    ],
    ['text that is not JSON', 'schema: solqrypt', /not valid JSON/],
    ['a truncated manifest', LOCAL_TEXT.slice(0, 100), /not valid JSON/],
  ])('rejects %s', (_name, text, expected) => {
    expect(problemOf(text)).toMatch(expected);
  });

  it('rejects empty input', () => {
    expect(problemOf(new Uint8Array(0))).toBe('the manifest is empty');
  });

  it('rejects input that is not a byte array', () => {
    const result = parseManifest(LOCAL_TEXT as unknown as Uint8Array, { sdkVersion: VERSION });
    expect(result).toEqual({ ok: false, problem: 'the manifest is not a byte array' });
  });
});

describe('canonical bytes', () => {
  const CANONICAL = /not in canonical form/;

  it.each([
    // JSON.parse keeps the last of duplicate keys, so these parse to a valid manifest.
    [
      'a duplicated top-level key with another value first',
      '"channel": "local",',
      '"channel": "release",\n  "channel": "local",',
    ],
    [
      'a duplicated top-level key with the same value',
      '"channel": "local",',
      '"channel": "local",\n  "channel": "local",',
    ],
    ['a duplicated entry key', '"size": 1431984,', '"size": 1,\n      "size": 1431984,'],
    [
      'top-level keys in another order',
      '"schema": "solqrypt-native-integrity/1",\n  "sdkVersion": "0.1.0",',
      '"sdkVersion": "0.1.0",\n  "schema": "solqrypt-native-integrity/1",',
    ],
    [
      'entry keys in another order',
      '      "size": 1431984,\n      "sha256": "2a0ad4ce9bed65dd7cb15e830792bb6c232b33c23f80709c1665493679196233"\n',
      '      "sha256": "2a0ad4ce9bed65dd7cb15e830792bb6c232b33c23f80709c1665493679196233",\n      "size": 1431984\n',
    ],
  ])('rejects %s', (_name, from, to) => {
    const text = replaceOnce(LOCAL_TEXT, from, to);
    // The content is still a valid manifest: only the canonical-bytes rule rejects it.
    expect(JSON.parse(text)).toBeTruthy();
    expect(problemOf(text)).toMatch(CANONICAL);
  });

  it.each([
    ['1431984.0', '1431984.0'],
    ['1.431984e6', '1.431984e6'],
    ['1431984e0', '1431984e0'],
    ['1431984E0', '1431984E0'],
    ['14319840e-1', '14319840e-1'],
  ])('rejects the size written as %s', (_name, spelling) => {
    const text = replaceOnce(LOCAL_TEXT, '1431984', spelling);
    expect((JSON.parse(text) as { targets: { size: number }[] }).targets[0]?.size).toBe(1_431_984);
    expect(problemOf(text)).toMatch(CANONICAL);
  });

  it('rejects an escaped character in a string', () => {
    expect(problemOf(replaceOnce(LOCAL_TEXT, '"0.1.0"', '"\\u0030.1.0"'))).toMatch(CANONICAL);
    expect(problemOf(replaceOnce(LOCAL_TEXT, '"local"', '"loc\\u0061l"'))).toMatch(CANONICAL);
  });

  it.each([
    ['CRLF line endings', LOCAL_TEXT.replace(/\n/g, '\r\n')],
    ['no final newline', LOCAL_TEXT.slice(0, -1)],
    ['two final newlines', `${LOCAL_TEXT}\n`],
    ['four-space indentation', LOCAL_TEXT.replace(/^( +)/gm, '$1$1')],
    ['tab indentation', LOCAL_TEXT.replace(/^ {2}/gm, '\t')],
    ['a trailing space', LOCAL_TEXT.replace('"local",', '"local", ')],
    ['a space before a colon', LOCAL_TEXT.replace('"channel":', '"channel" :')],
    ['minified JSON', `${JSON.stringify(JSON.parse(LOCAL_TEXT))}\n`],
    ['leading whitespace', ` ${LOCAL_TEXT}`],
  ])('rejects %s', (_name, text) => {
    expect(problemOf(text)).toMatch(CANONICAL);
  });

  it('rejects a byte-order mark', () => {
    const data = new Uint8Array([0xef, 0xbb, 0xbf, ...bytes(LOCAL_TEXT)]);
    expect(problemOf(data)).toBe('the manifest starts with a byte-order mark');
  });

  it.each([
    ['a lone continuation byte', [0x80]],
    ['an invalid byte', [0xff]],
    ['an overlong encoding of "/"', [0xc0, 0xaf]],
    ['an encoded surrogate', [0xed, 0xa0, 0x80]],
    ['a truncated sequence', [0xe2, 0x82]],
  ])('rejects invalid UTF-8: %s', (_name, sequence) => {
    const text = bytes(LOCAL_TEXT);
    const at = text.indexOf(0x30); // inside the version string "0.1.0"
    const data = new Uint8Array([...text.subarray(0, at), ...sequence, ...text.subarray(at)]);
    expect(problemOf(data)).toBe('the manifest is not valid UTF-8');
  });

  it('rejects valid UTF-8 outside ASCII, which the canonical form never contains', () => {
    expect(problemOf(replaceOnce(LOCAL_TEXT, '"0.1.0"', '"0.1.0é"'))).toMatch(
      /sdkVersion is missing or not a valid/,
    );
  });
});

describe('input size', () => {
  it('rejects input above the bound before parsing it', () => {
    const data = new Uint8Array(MAX_MANIFEST_BYTES + 1).fill(0x20);
    expect(problemOf(data)).toBe(
      `the manifest is larger than ${String(MAX_MANIFEST_BYTES)} bytes (${String(MAX_MANIFEST_BYTES + 1)})`,
    );
  });

  it('accepts input exactly at the bound as far as the size check goes', () => {
    const data = new Uint8Array(MAX_MANIFEST_BYTES).fill(0x20);
    expect(problemOf(data)).toBe('the manifest is not valid JSON');
  });
});

describe('robustness', () => {
  it('returns a result instead of throwing, for arbitrary bytes', () => {
    let seed = 12_345;
    const next = () => {
      seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
      return seed;
    };
    const valid = bytes(LOCAL_TEXT);
    for (let round = 0; round < 500; round += 1) {
      const data = Uint8Array.from(valid);
      const changes = 1 + (next() % 4);
      for (let change = 0; change < changes; change += 1) {
        data[next() % data.length] = next() % 256;
      }
      const result = parseManifest(data, { sdkVersion: VERSION });
      expect(typeof result.ok).toBe('boolean');
      if (result.ok) {
        // Only byte changes that reproduce the canonical text could pass.
        expect(serializeManifest(result.manifest)).toBe(new TextDecoder().decode(data));
      }
    }
  });
});
