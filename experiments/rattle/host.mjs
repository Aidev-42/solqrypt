import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { log } from 'node:console';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { platform } from 'node:process';

// Compatibility run only. Never report rustc results as Rattle results.
export function receive(input) {
  const dir = mkdtempSync(join(tmpdir(), 'solqrypt-'));
  try {
    const source = (file) => join(import.meta.dirname, file);
    for (const file of ['receiver.rs', 'bridge.rs', 'policy.rs'])
      copyFileSync(source(file), join(dir, file));
    for (const name of ['receiver', 'counter']) {
      const model = readFileSync(source(name + '.rt'), 'utf8');
      if (!model.startsWith('#![dialect(Rust)]')) throw new Error('Unexpected dialect');
      writeFileSync(
        join(dir, name === 'receiver' ? 'model.rs' : 'counter.rs'),
        model.slice(model.indexOf('\n')),
      );
    }
    function compile(name) {
      const target = join(dir, platform === 'win32' ? name + '.exe' : name);
      execFileSync('rustc', ['--edition=2021', join(dir, name + '.rs'), '-o', target], {
        cwd: import.meta.dirname,
      });
      return target;
    }
    assert.equal(
      execFileSync(compile('counter'), { encoding: 'utf8' }).trim(),
      readFileSync(source('counter.hex'), 'utf8').trim(),
    );
    log('Rust host compatibility:', execFileSync(compile('model'), { encoding: 'utf8' }).trim());
    return execFileSync(compile('bridge'), [], { input });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
