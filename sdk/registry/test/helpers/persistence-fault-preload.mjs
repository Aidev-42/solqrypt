// Test helper, preload (node --import) for rehearsals only: makes the acceptance tool's evidence persistence
// fail once the first confirmed signature has been journaled, to measure what is broadcast after
// a persistence failure. SQ_FAULT=journal: every later journal write fails (ENOSPC);
// SQ_FAULT=snapshot: every later snapshot (temporary file) fails (ENOSPC). The signature being
// persisted at the first failure is written to SQ_FAULT_LOG. Without SQ_FAULT it does nothing.
import { Buffer } from 'node:buffer';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import process from 'node:process';

const mode = process.env.SQ_FAULT;
const logPath = process.env.SQ_FAULT_LOG;
if (mode === 'journal' || mode === 'snapshot') {
  const fs = createRequire(import.meta.url)('node:fs');
  const orig = { openSync: fs.openSync, writeSync: fs.writeSync, writeFileSync: fs.writeFileSync };
  const journalFds = new Set();
  let armed = false;
  let fired = false;
  let lastSignature = null;
  const errno = (code) =>
    Object.assign(new Error(`${code}: injected by persistence-fault-preload`), { code });
  const fire = () => {
    if (fired) return;
    fired = true;
    if (logPath) {
      orig.writeFileSync(
        logPath,
        `${JSON.stringify({ mode, signature: lastSignature, time: new Date().toISOString() })}\n`,
        { flag: 'wx' },
      );
    }
  };
  fs.openSync = (p, ...rest) => {
    const s = String(p);
    if (mode === 'snapshot' && armed && s.includes('.tmp-')) {
      fire();
      throw errno('ENOSPC');
    }
    const fd = orig.openSync(p, ...rest);
    if (s.endsWith('.journal')) journalFds.add(fd);
    else journalFds.delete(fd);
    return fd;
  };
  fs.writeSync = (fd, buf, ...rest) => {
    if (!journalFds.has(fd) || typeof buf === 'string') return orig.writeSync(fd, buf, ...rest);
    const text = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength).toString('utf8');
    const m = /"signature":"([1-9A-HJ-NP-Za-km-z]+)"/.exec(text);
    if (m) lastSignature = m[1];
    if (mode === 'journal' && armed) {
      fire();
      throw errno('ENOSPC');
    }
    const n = orig.writeSync(fd, buf, ...rest);
    if (/"event":"confirmed"/.test(text)) armed = true;
    return n;
  };
  syncBuiltinESMExports();
}
