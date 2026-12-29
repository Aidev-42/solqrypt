// M6.3 private local preview: archive and exact production dependency checks.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
export const sdkDirectory = join(root, 'sdk/typescript');
export const registryDirectory = join(root, 'sdk/registry');
export const lockHash = '39dda2680b31d7ccab9b4c24e7a7ba50160971880eae8f680df9d0e307564902';
export const sdkName = '@solqrypt/sdk';
export const registryName = '@solqrypt/registry';
export const version = '0.1.0';

export function sha256(data) {
  return createHash('sha256').update(data).digest('hex');
}
export function integrity(data) {
  return 'sha512-' + createHash('sha512').update(data).digest('base64');
}
export function json(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}
export function regular(path) {
  assert(lstatSync(path).isFile(), 'expected regular file');
  assert.equal(realpathSync(path), path, 'redirected file');
  return readFileSync(path);
}
export function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: root,
    encoding: 'utf8',
    timeout: 300_000,
    maxBuffer: 8 * 1024 * 1024,
    ...options,
  });
  // Only surface known, non-secret npm/cache classifications, not raw output.
  if (result.status !== 0) {
    const code = /\b(ENOTCACHED|EINTEGRITY|ERESOLVE|EUSAGE|EBADENGINE|ETIMEDOUT)\b/.exec(
      result.stderr ?? '',
    )?.[1];
    throw new Error(
      `local command failed: ${command} (${code ?? result.error?.code ?? result.status ?? 'unknown'})`,
    );
  }
  return result.stdout.trim();
}
export function npm(args, cwd) {
  const cli = process.env.npm_execpath;
  assert(cli && isAbsolute(cli), 'npm_execpath must name the local npm CLI');
  return run(
    process.execPath,
    [
      cli,
      ...args,
      '--offline',
      '--ignore-scripts',
      '--no-audit',
      '--no-fund',
      '--registry=https://registry.npmjs.org',
    ],
    { cwd },
  );
}
export function git(args) {
  return run('git', args);
}
export function outsideRepo(path) {
  const absolute = resolve(path);
  const parent = realpathSync(dirname(absolute));
  const canonical = join(parent, absolute.split(sep).at(-1));
  const rel = relative(realpathSync(root), canonical);
  assert(
    rel === '..' || rel.startsWith('..' + sep) || isAbsolute(rel),
    'output must be outside repository',
  );
  return canonical;
}
export function sourceInventory(directory, kind) {
  const prefix = relative(root, directory).split(sep).join('/');
  const tracked = git(['ls-files', '--', prefix + '/src'])
    .split('\n')
    .filter(Boolean);
  assert(tracked.length > 0, 'no tracked source files');
  const files = ['package.json', 'LICENSE', 'README.md'];
  for (const path of tracked) {
    assert(
      path.startsWith(prefix + '/src/') && /^[a-zA-Z0-9_./-]+\.ts$/.test(path),
      'unexpected source path',
    );
    const local = path.slice(prefix.length + 1);
    assert(!local.split('/').includes('..'));
    files.push(local);
    const stem = local.replace(/^src\//, 'dist/').replace(/\.ts$/, '');
    files.push(stem + '.js', stem + '.js.map', stem + '.d.ts', stem + '.d.ts.map');
  }
  if (kind === 'sdk') {
    files.push(
      'native-integrity.json',
      'types/wasm-glue.d.ts',
      'wasm/solqrypt_wasm.js',
      'wasm/solqrypt_wasm_bg.wasm',
    );
  }
  return files.sort();
}
export function inspectArchive(tarball, directory, files) {
  return JSON.parse(
    run('python3', ['-I', join(root, 'scripts/developer-preview-archive.py'), tarball, directory], {
      input: JSON.stringify(files),
    }),
  );
}

// Resolve production dependencies using the actual nested lockfile locations.
// Optional peers are not installed as production roots. Every non-optional peer
// or optional dependency in this reviewed closure would require a new review.
function dependencyPath(packages, from, name) {
  let parent = from;
  while (true) {
    const candidate = (parent ? parent + '/' : '') + 'node_modules/' + name;
    if (Object.hasOwn(packages, candidate)) return candidate;
    const index = parent.lastIndexOf('/node_modules/');
    if (index < 0) {
      if (!parent) throw new Error('missing locked dependency: ' + name);
      parent = '';
    } else parent = parent.slice(0, index);
  }
}
export function productionClosure(lock) {
  assert.equal(lock.lockfileVersion, 3);
  const packages = lock.packages;
  const pending = ['node_modules/@solana/kit'];
  const paths = new Set();
  const byName = new Map();
  while (pending.length) {
    const path = pending.pop();
    if (paths.has(path)) continue;
    paths.add(path);
    const entry = packages[path];
    assert(entry && !entry.link && !entry.dev, 'unexpected dependency entry: ' + path);
    const name = path.split('node_modules/').at(-1);
    assert(!entry.name || entry.name === name, 'aliased dependency');
    assert(/^(@[a-z0-9_.-]+\/)?[a-z0-9_.-]+$/.test(name));
    assert(/^https:\/\/registry\.npmjs\.org\//.test(entry.resolved));
    assert(/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(entry.integrity));
    assert(!Object.keys(entry.optionalDependencies ?? {}).length, 'unexpected optional dependency');
    for (const peer of Object.keys(entry.peerDependencies ?? {})) {
      assert(entry.peerDependenciesMeta?.[peer]?.optional === true, 'unexpected required peer');
    }
    const identity = {
      name,
      version: entry.version,
      resolved: entry.resolved,
      integrity: entry.integrity,
      dependencies: entry.dependencies ?? {},
    };
    assert(!byName.has(name), 'multiple production versions require review: ' + name);
    byName.set(name, identity);
    for (const dependency of Object.keys(identity.dependencies)) {
      pending.push(dependencyPath(packages, path, dependency));
    }
  }
  return [...byName.values()].sort((a, b) => a.name.localeCompare(b.name, 'en'));
}
export function pinnedClosure() {
  const bytes = regular(join(root, 'package-lock.json'));
  assert.equal(sha256(bytes), lockHash, 'workspace lock changed');
  const closure = productionClosure(JSON.parse(bytes));
  assert.equal(closure.length, 47, 'reviewed production closure changed');
  return closure;
}

// Construct the detached lock from the exact reviewed production entries, not
// from cached packuments that might resolve a range to a different version.
// npm ci still validates the lock against the consumer manifest and checks
// cached tarball integrity. No new dependency metadata is fetched.
export function makeConsumerLock(workspaceLock, own, closure, rootDependencies) {
  assert.deepEqual(productionClosure(workspaceLock), closure);
  const name = 'solqrypt-local-preview-consumer';
  const packages = { '': { name, dependencies: rootDependencies } };
  for (const item of closure) {
    const matches = Object.entries(workspaceLock.packages).filter(
      ([path, entry]) =>
        path.split('node_modules/').at(-1) === item.name &&
        entry.version === item.version &&
        entry.resolved === item.resolved &&
        entry.integrity === item.integrity &&
        !entry.dev &&
        !entry.link,
    );
    assert.equal(matches.length, 1, 'ambiguous pinned entry: ' + item.name);
    packages['node_modules/' + item.name] = JSON.parse(JSON.stringify(matches[0][1]));
  }
  for (const item of own) {
    packages['node_modules/' + item.name] = {
      version,
      resolved: rootDependencies[item.name],
      integrity: item.integrity,
      ...(Object.keys(item.dependencies).length ? { dependencies: item.dependencies } : {}),
    };
  }
  return { name, lockfileVersion: 3, requires: true, packages };
}

// npm can hoist the nested undici-types entry in the detached consumer.
// Compare complete identities and dependency edges, rather than workspace paths.
// This preview expects a flat, single-version consumer closure and no extra packages.
export function validateConsumerLock(lock, own, closure, rootDependencies) {
  assert.equal(lock.lockfileVersion, 3);
  assert.deepEqual(lock.packages[''].dependencies, rootDependencies);
  assert(!lock.packages[''].workspaces && !lock.packages[''].devDependencies);
  const remaining = new Map(closure.map((item) => [item.name, item]));
  const local = new Map(own.map((item) => [item.name, item]));
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (path === '') continue;
    assert(path.startsWith('node_modules/'));
    const name = path.slice('node_modules/'.length);
    assert(/^(@[a-z0-9_.-]+\/)?[a-z0-9_.-]+$/.test(name), 'unexpected nested or malformed package');
    assert(!entry.link && !entry.dev && !entry.inBundle, 'unexpected package kind');
    assert(!entry.name || entry.name === name, 'aliased package');
    if (local.has(name)) {
      const expected = local.get(name);
      assert.equal(entry.version, version);
      assert.equal(entry.resolved, rootDependencies[name]);
      assert.equal(entry.integrity, expected.integrity);
      assert.deepEqual(entry.dependencies ?? {}, expected.dependencies);
      local.delete(name);
    } else {
      const expected = remaining.get(name);
      assert(expected, 'unexpected package: ' + name);
      assert.deepEqual(
        {
          name,
          version: entry.version,
          resolved: entry.resolved,
          integrity: entry.integrity,
          dependencies: entry.dependencies ?? {},
        },
        expected,
        'third-party lock identity mismatch: ' + name,
      );
      remaining.delete(name);
    }
  }
  assert.equal(local.size + remaining.size, 0, 'missing locked packages');
}
