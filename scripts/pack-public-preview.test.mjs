import assert from 'node:assert/strict';
import test from 'node:test';
import { privatePreviewMetadata } from './private-test-pack.mjs';

import {
  VERSION,
  assertPublicMetadata,
  optionalNativeDependencies,
  previewSdkMetadata,
  verifyExports,
} from './pack-public-preview.mjs';

function sdk() {
  return {
    name: '@solqrypt/sdk',
    version: VERSION,
    private: false,
    license: 'MIT',
    publishConfig: { access: 'public', tag: 'preview' },
  };
}

test('preview overlay adds exactly two pinned optional native dependencies', () => {
  const original = sdk();
  const result = previewSdkMetadata(original);

  assert.deepEqual(result, {
    ...original,
    optionalDependencies: {
      '@solqrypt/sdk-native-linux-x64-gnu': VERSION,
      '@solqrypt/sdk-native-win32-x64-msvc': VERSION,
    },
  });
});

test('preview overlay preserves the input manifest', () => {
  const original = sdk();
  const before = JSON.parse(JSON.stringify(original));

  previewSdkMetadata(original);

  assert.deepEqual(original, before);
});

test('private package metadata is rejected', () => {
  assert.throws(() => previewSdkMetadata({ ...sdk(), private: true }));
});

test('incorrect version is rejected', () => {
  assert.throws(() => previewSdkMetadata({ ...sdk(), version: '0.1.0' }));
});

test('incorrect publication tag is rejected', () => {
  assert.throws(() =>
    previewSdkMetadata({
      ...sdk(),
      publishConfig: { access: 'public', tag: 'latest' },
    }),
  );
});

test('unexpected installation hooks are rejected', () => {
  for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
    assert.throws(() =>
      assertPublicMetadata({ ...sdk(), scripts: { [hook]: 'unexpected' } }, '@solqrypt/sdk'),
    );
  }
});

test('existing optional dependencies are rejected', () => {
  assert.throws(() =>
    previewSdkMetadata({
      ...sdk(),
      optionalDependencies: optionalNativeDependencies(),
    }),
  );
});

test('unexpected required dependencies are rejected', () => {
  assert.throws(() =>
    previewSdkMetadata({
      ...sdk(),
      dependencies: { unexpected: '1.0.0' },
    }),
  );
});

test('all conditional exports refer to packed files', () => {
  verifyExports({ '.': { types: './dist/index.d.ts', default: './dist/index.js' } }, [
    'dist/index.d.ts',
    'dist/index.js',
  ]);
});

test('missing export is rejected', () => {
  assert.throws(() => verifyExports({ '.': './missing.js' }, []));
});

function publicSourceSdk() {
  return {
    ...sdk(),
    files: [
      'dist',
      'native-integrity.json',
      'src',
      'types',
      'wasm/solqrypt_wasm.js',
      'wasm/solqrypt_wasm_bg.wasm',
    ],
    scripts: { prepack: 'node ../../scripts/check-package-artifacts.mjs' },
  };
}

test('private test overlay preserves the original public SDK', () => {
  const original = publicSourceSdk();
  const before = JSON.parse(JSON.stringify(original));
  const result = privatePreviewMetadata(original);

  assert.equal(result.private, true);
  assert(!Object.hasOwn(result, 'publishConfig'));
  assert.equal(result.scripts.prepack, original.scripts.prepack);
  assert.equal(result.version, original.version);
  assert.deepEqual(original, before);
});

test('private preview overlay rejects unapproved versions', () => {
  assert.throws(() => privatePreviewMetadata({ ...publicSourceSdk(), version: '0.1.0' }));
});

test('private preview overlay rejects optional native dependencies', () => {
  assert.throws(() =>
    privatePreviewMetadata({
      ...publicSourceSdk(),
      optionalDependencies: optionalNativeDependencies(),
    }),
  );
});

test('private preview overlay rejects installation hooks and unexpected files', () => {
  assert.throws(() =>
    privatePreviewMetadata({
      ...publicSourceSdk(),
      scripts: { postinstall: 'unexpected' },
    }),
  );
  assert.throws(() =>
    privatePreviewMetadata({
      ...publicSourceSdk(),
      files: ['dist', 'unexpected'],
    }),
  );
});
