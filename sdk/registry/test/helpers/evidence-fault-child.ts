// Child process for the Rev4 crash-safety tests: drives the evidence writer (devnet/evidence-io.ts)
// through one scenario while injecting faults into node:fs for the evidence files only (the
// ES-module bindings are updated with syncBuiltinESMExports). Progress that the writer reported
// as durable is recorded in <dir>/durable.log (written with the original fs functions) and the
// outcome in <dir>/result.json, so the parent can compare them with what survived on disk.
// Usage: node evidence-fault-child.ts <scenario> <dir>
import type { PathLike } from 'node:fs';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import { join } from 'node:path';

const [scenario = '', dir = ''] = process.argv.slice(2);
const fs = createRequire(import.meta.url)('node:fs') as typeof import('node:fs');
const orig = {
  accessSync: fs.accessSync,
  openSync: fs.openSync,
  closeSync: fs.closeSync,
  writeSync: fs.writeSync,
  fsyncSync: fs.fsyncSync,
  renameSync: fs.renameSync,
  appendFileSync: fs.appendFileSync,
  writeFileSync: fs.writeFileSync,
};
const out = join(dir, 'evidence.json');
type Target = 'journal' | 'temporary' | 'evidence' | 'directory';
const fdTarget = new Map<number, Target>();
const targetOf = (p: string): Target | null =>
  p === `${out}.journal`
    ? 'journal'
    : p.startsWith(`${out}.tmp-`)
      ? 'temporary'
      : p === out
        ? 'evidence'
        : p === dir
          ? 'directory'
          : null;

interface Fault {
  write?: (target: Target, call: () => number, args: [Uint8Array, number, number]) => number;
  fsync?: (target: Target) => void;
  rename?: () => void;
  afterRename?: () => void;
  open?: (target: Target) => void;
}
let fault: Fault = {};
let opening = false;
let pendingTemporary: string | null = null;
fs.openSync = (p: PathLike, ...rest: unknown[]) => {
  const target = targetOf(String(p));
  pendingTemporary = target === 'temporary' ? String(p) : null;
  if (target !== null && !opening) {
    opening = true;
    try {
      fault.open?.(target);
    } finally {
      opening = false;
    }
  }
  const fd = (orig.openSync as (...a: unknown[]) => number)(p, ...rest);
  if (target !== null) fdTarget.set(fd, target);
  else fdTarget.delete(fd);
  return fd;
};
fs.closeSync = (fd: number) => {
  orig.closeSync(fd);
  fdTarget.delete(fd);
};
fs.writeSync = (fd: number, ...args: unknown[]) => {
  const target = fdTarget.get(fd);
  const call = () => (orig.writeSync as (...a: unknown[]) => number)(fd, ...args);
  if (target !== undefined && fault.write !== undefined) {
    return fault.write(target, call, args as [Uint8Array, number, number]);
  }
  return call();
};
fs.fsyncSync = (fd: number) => {
  const target = fdTarget.get(fd);
  if (target !== undefined) fault.fsync?.(target);
  orig.fsyncSync(fd);
};
fs.renameSync = (a: PathLike, b: PathLike) => {
  if (targetOf(String(b)) === 'evidence') fault.rename?.();
  orig.renameSync(a, b);
  if (targetOf(String(b)) === 'evidence') fault.afterRename?.();
};
syncBuiltinESMExports();

const io = await import('../../devnet/evidence-io.ts');

const durable = (line: string) => {
  orig.appendFileSync(join(dir, 'durable.log'), `${line}\n`);
};
const result = (value: Record<string, unknown>) => {
  fault = {};
  orig.writeFileSync(join(dir, 'result.json'), `${JSON.stringify(value)}\n`);
};
const sig = (n: number) => ({
  event: 'confirmed',
  label: `tx ${String(n)}`,
  signature: `S${String(n).padStart(4, '0')}${'z'.repeat(83)}`,
});
const errno = (code: string) => Object.assign(new Error(`${code}: injected`), { code });
const kill = () => {
  // Witness that the requested interruption point was actually reached.
  orig.writeFileSync(join(dir, 'kill.trigger'), scenario);
  return process.kill(process.pid, 'SIGKILL');
};
const codeOf = (e: unknown) => (e as { code?: string }).code ?? String(e);
// Windows has no /proc: count only successfully opened writer descriptors observed by this
// fixture, not every descriptor in the process. POSIX retains the original process-wide check.
const fdScope = process.platform === 'win32' ? 'writer-tracked' : 'process-wide';
const openFds = () =>
  process.platform === 'win32' ? fdTarget.size : fs.readdirSync('/proc/self/fd').length;
/** Writes half of the requested bytes, then dies or fails. */
const half = (args: [Uint8Array, number, number], then: () => never): never => {
  const [buf, off, len] = args;
  orig.writeSync(fdOfLastCall, buf, off, Math.max(1, Math.floor(len / 2)));
  return then();
};
let fdOfLastCall = -1;
{
  const w = fs.writeSync;
  fs.writeSync = (fd: number, ...args: unknown[]) => {
    fdOfLastCall = fd;
    return (w as (...a: unknown[]) => number)(fd, ...args);
  };
  syncBuiltinESMExports();
}

/** Reserve with a journal, 3 durable records and one durable snapshot holding them. */
function prepared(): ReturnType<typeof io.reserveEvidence> {
  const r = io.reserveEvidence(
    out,
    { tool: 'solqrypt-devnet-acceptance', mode: 'rehearsal-localnet' },
    { journal: true },
  );
  for (let n = 1; n <= 3; n += 1) {
    r.append(sig(n));
    durable(`record ${String(n)}`);
  }
  r.write({
    tool: 'solqrypt-devnet-acceptance',
    incomplete: true,
    journal: [sig(1), sig(2), sig(3)],
  });
  durable('snapshot 3');
  return r;
}

const scenarios: Record<string, () => void> = {
  'output-parent-access-denied': () => {
    // Fault injection, not a claim about NTFS ACL or POSIX mode semantics.
    fs.accessSync = (p, mode) => {
      if (String(p) === dir) throw errno('EACCES');
      orig.accessSync(p, mode);
    };
    syncBuiltinESMExports();
    let error = '';
    let message = '';
    try {
      io.assertOutputAbsent(out);
    } catch (e) {
      error = codeOf(e);
      message = (e as Error).message;
    } finally {
      fs.accessSync = orig.accessSync;
      syncBuiltinESMExports();
    }
    result({
      error,
      message,
      evidenceExists: fs.existsSync(out),
      journalExists: fs.existsSync(io.journalPathOf(out)),
    });
  },
  'kill-during-journal-append': () => {
    const r = prepared();
    fault.write = (t, call, args) => (t === 'journal' ? half(args, kill as () => never) : call());
    r.append(sig(4));
  },
  'kill-during-snapshot-write': () => {
    const r = prepared();
    fault.write = (t, call, args) => (t === 'temporary' ? half(args, kill as () => never) : call());
    r.write({ incomplete: true, journal: [sig(1), sig(2), sig(3), sig(4)] });
  },
  'kill-before-rename': () => {
    const r = prepared();
    fault.rename = kill;
    r.write({ incomplete: true, journal: [sig(1), sig(2), sig(3), sig(4)] });
  },
  'kill-after-rename': () => {
    const r = prepared();
    if (process.platform === 'win32') {
      // The writer intentionally does not fsync directories on Windows.
      // Interrupt immediately after the actual rename succeeds instead.
      fault.afterRename = kill;
    } else {
      fault.fsync = (t) => {
        if (t === 'directory') kill();
      };
    }
    r.write({ incomplete: true, journal: [sig(1), sig(2), sig(3), sig(4)] });
  },
  'short-writes': () => {
    const r = prepared();
    fault.write = (_t, _call, args) => {
      const [buf, off, len] = args;
      return orig.writeSync(fdOfLastCall, buf, off, Math.max(1, Math.floor(len / 3)));
    };
    r.append(sig(4));
    r.write({ incomplete: true, journal: [sig(1), sig(2), sig(3), sig(4)] });
    result({ ok: true });
  },
  'zero-byte-writes-transient': () => {
    const r = prepared();
    let zeros = 0;
    fault.write = (_t, call) => (zeros++ % 4 < 3 ? 0 : call());
    r.append(sig(4));
    r.write({ incomplete: true, journal: [sig(1), sig(2), sig(3), sig(4)] });
    result({ ok: true });
  },
  'zero-byte-writes-persistent': () => {
    const r = prepared();
    fault.write = () => 0;
    const errors: string[] = [];
    for (const f of [
      () => {
        r.append(sig(4));
      },
      () => {
        r.write({ incomplete: true, journal: [sig(4)] });
      },
    ]) {
      try {
        f();
      } catch (e) {
        errors.push(codeOf(e));
      }
    }
    result({ errors });
  },
  'interrupted-writes-transient': () => {
    const r = prepared();
    let n = 0;
    fault.write = (_t, call) => {
      if (n++ % 3 < 2) throw errno('EINTR');
      return call();
    };
    r.append(sig(4));
    r.write({ incomplete: true, journal: [sig(1), sig(2), sig(3), sig(4)] });
    result({ ok: true });
  },
  'interrupted-writes-persistent': () => {
    const r = prepared();
    fault.write = () => {
      throw errno('EAGAIN');
    };
    const errors: string[] = [];
    for (const f of [
      () => {
        r.append(sig(4));
      },
      () => {
        r.write({ incomplete: true, journal: [sig(4)] });
      },
    ]) {
      try {
        f();
      } catch (e) {
        errors.push(codeOf(e));
      }
    }
    result({ errors });
  },
  'filesystem-error-then-recovery': () => {
    const r = prepared();
    // Record 4: half of it reaches the file, then the disk is full; record 5 succeeds later.
    fault.write = (t, call, args) =>
      t === 'journal'
        ? half(args, () => {
            throw errno('ENOSPC');
          })
        : call();
    const errors: string[] = [];
    try {
      r.append(sig(4));
    } catch (e) {
      errors.push(codeOf(e));
    }
    fault.write = (t, call) => {
      if (t === 'temporary') throw errno('ENOSPC');
      return call();
    };
    try {
      r.write({ incomplete: true, journal: [sig(1), sig(2), sig(3), sig(4)] });
    } catch (e) {
      errors.push(codeOf(e));
    }
    fault = {};
    r.append(sig(5));
    durable('record 5');
    result({ errors, leftovers: fs.readdirSync(dir).filter((n) => n.includes('.tmp-')) });
  },
  'fsync-failure': () => {
    const r = prepared();
    fault.fsync = (t) => {
      if (t !== 'directory') throw errno('EIO');
    };
    const errors: string[] = [];
    for (const f of [
      () => {
        r.append(sig(4));
      },
      () => {
        r.write({ incomplete: true, journal: [sig(4)] });
      },
    ]) {
      try {
        f();
      } catch (e) {
        errors.push(codeOf(e));
      }
    }
    result({ errors, leftovers: fs.readdirSync(dir).filter((n) => n.includes('.tmp-')) });
  },
  'failed-first-update-then-abandon': () => {
    const r = io.reserveEvidence(out, { tool: 'solqrypt-devnet-acceptance' }, { journal: true });
    let once = true;
    fault.fsync = (t) => {
      if (t === 'journal' && once) {
        once = false;
        throw errno('EIO');
      }
    };
    let error = '';
    try {
      r.append(sig(1)); // written, but its flush failed
    } catch (e) {
      error = codeOf(e);
    }
    r.abandon();
    result({ error });
  },
  'failed-first-snapshot-then-abandon': () => {
    const r = io.reserveEvidence(out, { tool: 'solqrypt-devnet-deploy-record' });
    let directoryFlushes = 0;
    let once = true;
    fault.fsync = (t) => {
      if (t === 'directory' && once) {
        once = false;
        directoryFlushes += 1;
        throw errno('EIO'); // the new snapshot is in place; only the directory flush failed
      }
    };
    let error = '';
    try {
      r.write({ tool: 'solqrypt-devnet-deploy-record', transactions: [sig(1)] });
    } catch (e) {
      error = codeOf(e);
    }
    r.abandon();
    result({ error, directoryFlushes });
  },
  'initialization-failure': () => {
    const before = openFds();
    const outcomes: string[] = [];
    fault.write = (t, call) => {
      if (t === 'evidence') throw errno('ENOSPC');
      return call();
    };
    try {
      io.reserveEvidence(out, { tool: 'x' }, { journal: true });
    } catch (e) {
      outcomes.push(codeOf(e));
    }
    fault = {
      open: (t) => {
        if (t === 'journal') throw errno('EACCES');
      },
    };
    try {
      io.reserveEvidence(out, { tool: 'x' }, { journal: true });
    } catch (e) {
      outcomes.push((e as Error).message);
    }
    fault = {};
    const after = openFds();
    const leftovers = fs.readdirSync(dir).filter((n) => n.startsWith('evidence'));
    const r = io.reserveEvidence(out, { tool: 'x' }, { journal: true });
    r.close();
    result({ outcomes, fdScope, leakedFds: after - before, leftovers, retried: true });
  },
  // Rev5, F-R4-01: the directory flush fails after a successful rename.
  'directory-fsync-after-rename': () => {
    const baseline = openFds();
    const r = io.reserveEvidence(out, { tool: 'x' }, { journal: true });
    r.write({ n: 1 });
    const beforeWrite = openFds();
    let directoryFlushes = 0;
    fault.fsync = (t) => {
      if (t === 'directory') {
        directoryFlushes += 1;
        throw errno('EIO');
      }
    };
    let error = '';
    try {
      r.write({ n: 2 });
    } catch (e) {
      error = codeOf(e);
    }
    fault = {};
    const afterWrite = openFds();
    const snapshot = JSON.parse(fs.readFileSync(out, 'utf8')) as unknown;
    r.write({ n: 3 }); // the reservation still owns the current file
    const afterNext = openFds();
    r.close();
    result({
      error,
      fdScope,
      directoryFlushes,
      beforeWrite,
      afterWrite,
      afterNext,
      snapshot,
      leakedAfterClose: openFds() - baseline,
    });
  },
  // Rev5, F-R4-02: a file appears at the temporary path chosen by the writer (simulated race).
  'temporary-path-taken': () => {
    const r = io.reserveEvidence(out, { tool: 'x' });
    const sentinels: string[] = [];
    let collisions = 1;
    fault.open = (t) => {
      if (t !== 'temporary' || collisions <= 0 || pendingTemporary === null) return;
      collisions -= 1;
      orig.writeFileSync(pendingTemporary, 'SENTINEL\n'); // created just before the writer's open
      sentinels.push(pendingTemporary);
    };
    r.write({ n: 1 });
    fault = {};
    const kept = sentinels.filter(
      (x) => fs.existsSync(x) && fs.readFileSync(x, 'utf8') === 'SENTINEL\n',
    );
    const snapshot = JSON.parse(fs.readFileSync(out, 'utf8')) as unknown;
    r.close();
    result({ sentinels: sentinels.length, kept: kept.length, snapshot });
  },
  'temporary-path-always-taken': () => {
    const r = io.reserveEvidence(out, { tool: 'x' });
    r.write({ n: 1 });
    const sentinels: string[] = [];
    fault.open = (t) => {
      if (t !== 'temporary' || pendingTemporary === null) return;
      orig.writeFileSync(pendingTemporary, 'SENTINEL\n');
      sentinels.push(pendingTemporary);
    };
    let error = '';
    try {
      r.write({ n: 2 });
    } catch (e) {
      error = codeOf(e);
    }
    fault = {};
    const kept = sentinels.filter(
      (x) => fs.existsSync(x) && fs.readFileSync(x, 'utf8') === 'SENTINEL\n',
    );
    const snapshot = JSON.parse(fs.readFileSync(out, 'utf8')) as unknown;
    r.close();
    result({ error, sentinels: sentinels.length, kept: kept.length, snapshot });
  },
  'revision4-temporary-name-taken': () => {
    // The exact revision 4 reproduction: a file at <out>.tmp-<pid>-1 before the first update.
    const r = io.reserveEvidence(out, { tool: 'x' });
    const path = `${out}.tmp-${String(process.pid)}-1`;
    orig.writeFileSync(path, 'SENTINEL\n');
    r.write({ n: 1 });
    const snapshot = JSON.parse(fs.readFileSync(out, 'utf8')) as unknown;
    r.close();
    result({ kept: fs.readFileSync(path, 'utf8') === 'SENTINEL\n', snapshot });
  },
  'replaced-by-another-file': () => {
    const r = prepared();
    fs.unlinkSync(out);
    orig.writeFileSync(out, '{"someone":"else"}\n');
    let error = '';
    try {
      r.write({ incomplete: true, journal: [sig(4)] });
    } catch (e) {
      error = codeOf(e);
    }
    r.abandon();
    result({ error });
  },
  'reserve-once': () => {
    try {
      const r = io.reserveEvidence(out, { tool: 'x', pid: process.pid }, { journal: true });
      r.append(sig(process.pid % 1000));
      r.close();
      orig.writeFileSync(
        join(dir, `result-${String(process.pid)}.json`),
        JSON.stringify({ reserved: true }),
      );
    } catch (e) {
      orig.writeFileSync(
        join(dir, `result-${String(process.pid)}.json`),
        JSON.stringify({ reserved: false, message: (e as Error).message }),
      );
    }
  },
  stress: () => {
    const r = io.reserveEvidence(
      out,
      { tool: 'solqrypt-devnet-acceptance', mode: 'rehearsal-localnet' },
      { journal: true },
    );
    const pad = 'p'.repeat(4000);
    for (let i = 1; ; i += 1) {
      r.append(sig(i));
      durable(`record ${String(i)}`);
      r.write({ incomplete: true, seq: i, padding: Array.from({ length: 400 }, () => pad) });
      durable(`snapshot ${String(i)}`);
      if (i === 1) orig.writeFileSync(join(dir, 'stress.ready'), 'ready');
    }
  },
};

const run = scenarios[scenario];
if (run === undefined) throw new Error(`unknown scenario ${scenario}`);
run();
