import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  inspectArchive,
  pinnedClosure,
  productionClosure,
  makeConsumerLock,
  run,
  validateConsumerLock,
  json,
  root,
} from './developer-preview-common.mjs';

const closure = pinnedClosure();
const own = [
  { name: '@solqrypt/sdk', integrity: 'sha512-local-sdk', dependencies: {} },
  {
    name: '@solqrypt/registry',
    integrity: 'sha512-local-registry',
    dependencies: { '@solana/kit': '8.7.0', '@solqrypt/sdk': '0.1.0' },
  },
];
const deps = {
  '@solqrypt/sdk': 'file:artifacts/sdk.tgz',
  '@solqrypt/registry': 'file:artifacts/registry.tgz',
  '@solana/kit': '8.7.0',
};
function fixture() {
  const packages = { '': { dependencies: deps } };
  for (const { name, ...entry } of closure) packages['node_modules/' + name] = { ...entry };
  for (const entry of own)
    packages['node_modules/' + entry.name] = {
      version: '0.1.0',
      resolved: deps[entry.name],
      integrity: entry.integrity,
      dependencies: entry.dependencies,
    };
  return JSON.parse(JSON.stringify({ lockfileVersion: 3, packages }));
}
const validate = (lock) => validateConsumerLock(lock, own, closure, deps);
test('production closure uses nested runtime package rather than root development package', () => {
  assert.equal(closure.length, 47);
  assert.equal(closure.find((x) => x.name === 'undici-types').version, '8.14.1');
  assert.equal(closure.find((x) => x.name === 'ws').version, '8.23.4');
  assert(!closure.some((x) => x.name === 'typescript' || x.name === '@types/node'));
  const lock = json(join(root, 'package-lock.json'));
  delete lock.packages['node_modules/@solana/rpc-transport-http/node_modules/undici-types'];
  assert.throws(() => productionClosure(lock));
});
test('exact detached consumer lock accepted', () => validate(fixture()));
test('constructed consumer lock hoists correct nested runtime version without development dependencies', () => {
  const lock = makeConsumerLock(json(join(root, 'package-lock.json')), own, closure, deps);
  validate(lock);
  assert.equal(lock.packages['node_modules/undici-types'].version, '8.14.1');
  assert.equal(Object.keys(lock.packages).length, 50);
});
for (const [description, mutate] of [
  [
    'wrong runtime dependency version',
    (l) => {
      l.packages['node_modules/undici-types'].version = '8.9.0';
    },
  ],
  [
    'modified integrity',
    (l) => {
      l.packages['node_modules/ws'].integrity = 'sha512-other';
    },
  ],
  [
    'alternate registry',
    (l) => {
      l.packages['node_modules/ws'].resolved = 'https://other.invalid/ws.tgz';
    },
  ],
  [
    'missing dependency',
    (l) => {
      delete l.packages['node_modules/ws'];
    },
  ],
  [
    'unexpected entry',
    (l) => {
      l.packages['node_modules/unexpected'] = {};
    },
  ],
  [
    'changed dependency edge',
    (l) => {
      l.packages['node_modules/@solana/kit'].dependencies = {};
    },
  ],
  [
    'workspace link',
    (l) => {
      l.packages['node_modules/@solqrypt/sdk'].link = true;
    },
  ],
  [
    'different local tarball',
    (l) => {
      l.packages['node_modules/@solqrypt/sdk'].resolved = 'file:other.tgz';
    },
  ],
  [
    'changed local integrity',
    (l) => {
      l.packages['node_modules/@solqrypt/sdk'].integrity = 'sha512-other';
    },
  ],
  [
    'nested unexpected package',
    (l) => {
      l.packages['node_modules/@solana/kit/node_modules/ws'] = {};
    },
  ],
]) {
  test('refuses ' + description, () => {
    const lock = fixture();
    mutate(lock);
    assert.throws(() => validate(lock));
  });
}

test('archive verification accepts only exact regular member inventory and bytes', () => {
  const directory = mkdtempSync(join(tmpdir(), 'solqrypt-preview-test-'));
  try {
    const source = join(directory, 'source');
    mkdirSync(source);
    writeFileSync(join(source, 'README.md'), 'preview\n');
    // Build small synthetic local archives without extracting them.
    const python = `
import io, pathlib, sys, tarfile
root = pathlib.Path(sys.argv[1])
for kind in ['valid', 'extra', 'duplicate', 'symlink', 'traversal', 'changed']:
    with tarfile.open(root / (kind + '.tgz'), 'w:gz') as tar:
        def add(name, data):
            item = tarfile.TarInfo(name)
            item.size = len(data)
            tar.addfile(item, io.BytesIO(data))
        if kind == 'symlink':
            item = tarfile.TarInfo('package/README.md')
            item.type = tarfile.SYMTYPE
            item.linkname = 'target'
            tar.addfile(item)
        else:
            add('package/README.md', b'changed\\n' if kind == 'changed' else b'preview\\n')
        if kind == 'extra':
            add('package/extra.txt', b'extra')
        if kind == 'duplicate':
            add('package/README.md', b'preview\\n')
        if kind == 'traversal':
            add('package/../outside.txt', b'extra')
`;
    run('python3', ['-I', '-c', python, directory]);
    assert.equal(
      inspectArchive(join(directory, 'valid.tgz'), source, ['README.md'])['README.md'].bytes,
      8,
    );
    for (const kind of ['extra', 'duplicate', 'symlink', 'traversal', 'changed']) {
      assert.throws(() => inspectArchive(join(directory, kind + '.tgz'), source, ['README.md']));
    }
  } finally {
    rmSync(directory, { recursive: true });
  }
});
