/**
 * Evidence files of the Devnet tools: created exclusively, never overwritten, crash-safe.
 *
 * `assertOutputAbsent` refuses an output path that exists (or whose signature journal exists), or
 * whose parent is missing, not a directory or not writable. `reserveEvidence` creates the
 * destination exclusively before a tool reads the network or sends anything; afterwards the tool
 * changes only its own reserved files, and never by truncating or rewriting in place:
 *
 *  - snapshot (`write`): the complete new content goes to a fresh temporary file in the same
 *    directory (written in full, `fsync`), which then replaces the evidence file by `rename`
 *    (atomic on POSIX file systems; `MoveFileExW` with replace on Windows), followed by an
 *    `fsync` of the directory where the platform supports it. Until the rename, the previous
 *    snapshot is untouched; after a crash the file holds either the previous or the new
 *    snapshot, never a mix or nothing.
 *  - signature journal (`append`, optional): `<evidence>.journal`, created exclusively at the
 *    reservation and opened append-only. Each record is one self-checking line (SHA-256 of its
 *    JSON) preceded by a newline, written in full and flushed with `fsync` before `append`
 *    returns. Records are never rewritten, so a crash or a failed write can damage at most the
 *    record being written; `readJournal` skips damaged records and keeps every complete one.
 *
 * Every write loops over short writes, retries interrupted (`EINTR`/`EAGAIN`) and zero-byte
 * writes a bounded number of times, and otherwise fails with `EvidenceIoError` without touching
 * previously durable content. Design and residual risks: CRASH-SAFETY.md. The P4 integration
 * scripts keep `harness.writeEvidence` unchanged.
 */
import { createHash, randomBytes } from 'node:crypto';
import {
  accessSync,
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import type { Stats } from 'node:fs';
import { basename, dirname, resolve } from 'node:path';

import { RegistryError } from '@solqrypt/registry';

import { assertNoSecrets, toJson } from '../integration/harness.ts';

/** An evidence file could not be written durably; previously durable content is unchanged. */
export class EvidenceIoError extends Error {
  override readonly name = 'EvidenceIoError';
  readonly code: string;
  constructor(message: string, code: string) {
    super(message);
    this.code = code;
  }
}

function exists(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch {
    return false;
  }
}

/** Path of the signature journal of an evidence file. */
export function journalPathOf(path: string): string {
  return `${path}.journal`;
}

/**
 * Refuses an output path that already exists (file, directory or link), or whose signature
 * journal exists, or whose parent directory is missing, not a directory or not writable.
 */
export function assertOutputAbsent(path: string): void {
  for (const p of [path, journalPathOf(path)]) {
    if (exists(p)) {
      throw new RegistryError(
        'INVALID_ARGUMENT',
        `${p} exists; existing evidence is preserved (choose a new output path)`,
      );
    }
  }
  const parent = dirname(resolve(path));
  let parentStat: Stats;
  try {
    parentStat = statSync(parent);
  } catch {
    throw new RegistryError('INVALID_ARGUMENT', `output directory ${parent} does not exist`);
  }
  if (!parentStat.isDirectory()) {
    throw new RegistryError('INVALID_ARGUMENT', `output parent ${parent} is not a directory`);
  }
  try {
    accessSync(parent, constants.W_OK);
  } catch {
    throw new RegistryError('INVALID_ARGUMENT', `output directory ${parent} is not writable`);
  }
}

const TRANSIENT = new Set(['EINTR', 'EAGAIN']);
const MAX_RETRIES = 8;

function errnoOf(error: unknown): string {
  return (error as NodeJS.ErrnoException).code ?? 'unknown';
}

function sleepMs(ms: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/**
 * Writes every byte of `data` (looping over short writes). Interrupted and zero-byte writes are
 * retried up to MAX_RETRIES times in a row; any other error, or too many retries, throws
 * EvidenceIoError. `position` null = at the current offset (append-only descriptors).
 */
export function writeFully(fd: number, data: Uint8Array, position: number | null): void {
  let done = 0;
  let retries = 0;
  while (done < data.length) {
    let n: number;
    try {
      n = writeSync(fd, data, done, data.length - done, position === null ? null : position + done);
    } catch (error) {
      const code = errnoOf(error);
      if (TRANSIENT.has(code) && retries < MAX_RETRIES) {
        retries += 1;
        continue;
      }
      throw new EvidenceIoError(`evidence write failed (${code})`, code);
    }
    if (!Number.isInteger(n) || n < 0 || n > data.length - done) {
      throw new EvidenceIoError('evidence write returned an invalid byte count', 'EIO');
    }
    if (n === 0) {
      if (retries >= MAX_RETRIES) {
        throw new EvidenceIoError('evidence write made no progress (zero-byte writes)', 'EIO');
      }
      retries += 1;
      continue;
    }
    done += n;
    retries = 0;
  }
}

function syncFd(fd: number): void {
  try {
    fsyncSync(fd);
  } catch (error) {
    const code = errnoOf(error);
    throw new EvidenceIoError(`evidence fsync failed (${code})`, code);
  }
}

/**
 * Flushes a directory entry change (create, rename) on platforms that support fsync on a
 * directory. Windows has no directory fsync (NTFS journals its metadata); there it is skipped.
 */
export function syncDirectory(dir: string): void {
  if (process.platform === 'win32') {
    return;
  }
  let fd: number | undefined;
  try {
    fd = openSync(dir, 'r');
    fsyncSync(fd);
  } catch (error) {
    const code = errnoOf(error);
    throw new EvidenceIoError(`directory fsync failed for ${dir} (${code})`, code);
  } finally {
    if (fd !== undefined) {
      closeSync(fd);
    }
  }
}

function closeQuietly(fd: number | undefined): void {
  if (fd === undefined) {
    return;
  }
  try {
    closeSync(fd);
  } catch {
    // the descriptor is released either way
  }
}

function unlinkQuietly(path: string): void {
  try {
    unlinkSync(path);
  } catch {
    // best effort: a leftover temporary file never carries the evidence name
  }
}

function serialize(value: unknown): Buffer {
  const text = `${toJson(value)}\n`;
  assertNoSecrets(text);
  return Buffer.from(text, 'utf8');
}

function renameWithRetry(from: string, to: string): void {
  for (let attempt = 0; ; attempt += 1) {
    try {
      renameSync(from, to);
      return;
    } catch (error) {
      const code = errnoOf(error);
      // Windows: a scanner or indexer briefly holding the target refuses the replace.
      if (
        process.platform === 'win32' &&
        ['EPERM', 'EBUSY', 'EACCES'].includes(code) &&
        attempt < 20
      ) {
        sleepMs(50);
        continue;
      }
      throw new EvidenceIoError(`evidence rename failed (${code})`, code);
    }
  }
}

let temporaryCounter = 0;

/**
 * True if `pin` (a descriptor kept open on the reserved file, so its inode cannot be reused)
 * still names the file at `path`.
 */
function pinnedAt(pin: number, path: string): boolean {
  try {
    const held = fstatSync(pin, { bigint: true });
    return held.nlink > 0n && held.ino === lstatSync(path, { bigint: true }).ino;
  } catch {
    return false;
  }
}

/**
 * Replaces `path` atomically with `data` (temporary file, full write, fsync, rename, directory
 * fsync) if `path` is still the file pinned by `holder.pin`.
 *
 * Descriptor ownership: on success the old pin is closed and `holder.pin` is the descriptor of
 * the new file (also returned). The temporary file's descriptor is moved into `holder.pin` right
 * after the rename, before the directory flush, so a failure of that flush leaves the caller
 * holding the new file's descriptor (no leak); the error is still thrown (the new snapshot is in
 * place but its directory entry may not be durable yet). On any failure before the rename,
 * `path` is untouched, `holder.pin` is unchanged (unless it was released for a Windows rename)
 * and the temporary file is removed: only the file this call created (same inode), never a
 * file it did not create.
 */
function replaceAtomically(path: string, data: Uint8Array, holder: { pin?: number }): number {
  temporaryCounter += 1;
  let temporary = '';
  let fd: number | undefined;
  let createdIno: bigint | undefined;
  let renamed = false;
  try {
    // An unpredictable name; a name that exists already is never touched, only skipped.
    for (let attempt = 0; fd === undefined; attempt += 1) {
      temporary = `${path}.tmp-${String(process.pid)}-${String(temporaryCounter)}-${randomBytes(8).toString('hex')}`;
      try {
        fd = openSync(temporary, 'wx', 0o644);
      } catch (error) {
        const code = errnoOf(error);
        if (code === 'EEXIST' && attempt < 4) {
          continue;
        }
        throw new EvidenceIoError(`cannot create a temporary evidence file (${code})`, code);
      }
    }
    createdIno = fstatSync(fd, { bigint: true }).ino;
    writeFully(fd, data, 0);
    syncFd(fd);
    if (holder.pin === undefined || !pinnedAt(holder.pin, path)) {
      throw new EvidenceIoError(`${path} is no longer the reserved evidence file`, 'ESTALE');
    }
    if (process.platform === 'win32') {
      // Windows may refuse to replace a file that is held open: release the pin first.
      closeQuietly(holder.pin);
      delete holder.pin;
    }
    renameWithRetry(temporary, path);
    renamed = true;
    closeQuietly(holder.pin);
    holder.pin = fd; // ownership moves to the caller before anything else can fail
    fd = undefined;
    syncDirectory(dirname(resolve(path)));
    return holder.pin;
  } finally {
    if (!renamed && fd !== undefined && createdIno !== undefined && pinnedAt(fd, temporary)) {
      unlinkQuietly(temporary); // still the file this call created
    }
    closeQuietly(fd);
  }
}

function reopenPin(path: string): number | undefined {
  try {
    return openSync(path, 'r');
  } catch {
    return undefined;
  }
}

const JOURNAL_TAG = 'J1';

/** The evidence JSON form (toJson: bigints, bytes, errors) on one line: no newlines in a record. */
function compactJson(value: unknown): string {
  return JSON.stringify(JSON.parse(toJson(value)));
}

function journalLine(record: unknown): Buffer {
  const json = compactJson(record);
  assertNoSecrets(json);
  const hash = createHash('sha256').update(json).digest('hex');
  return Buffer.from(`\n${JOURNAL_TAG} ${hash} ${json}`, 'utf8');
}

export interface JournalRead {
  /** Complete, checksum-valid records in file order (the header first). */
  readonly records: readonly Record<string, unknown>[];
  /** Damaged or incomplete records (1-based line numbers), skipped. */
  readonly invalidLines: readonly number[];
  /** The checksum-valid records with their 1-based line numbers. */
  readonly entries: readonly { readonly line: number; readonly record: Record<string, unknown> }[];
  /** The text of every damaged or incomplete record, kept for recovery (never trusted). */
  readonly invalid: readonly { readonly line: number; readonly text: string }[];
  /** False if the file does not start with a record separator (a newline): a leading record is damaged. */
  readonly startsWithSeparator: boolean;
}

/**
 * Reads a signature journal, keeping every complete record and skipping damaged ones (their text
 * is returned in `invalid` so recovery can still look at it). Checksums and JSON syntax only:
 * record schemas and the header are validated by the recovery tool.
 */
export function readJournal(path: string): JournalRead {
  const records: Record<string, unknown>[] = [];
  const invalidLines: number[] = [];
  const entries: { line: number; record: Record<string, unknown> }[] = [];
  const invalid: { line: number; text: string }[] = [];
  const text = readFileSync(path, 'utf8');
  const bad = (i: number, line: string) => {
    invalidLines.push(i + 1);
    invalid.push({ line: i + 1, text: line });
  };
  text.split('\n').forEach((line, i) => {
    if (line === '') {
      return;
    }
    const m = /^J1 ([0-9a-f]{64}) (.+)$/.exec(line);
    const json = m?.[2];
    if (json === undefined || createHash('sha256').update(json).digest('hex') !== m?.[1]) {
      bad(i, line);
      return;
    }
    try {
      const value = JSON.parse(json) as unknown;
      if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
        records.push(value as Record<string, unknown>);
        entries.push({ line: i + 1, record: value as Record<string, unknown> });
      } else {
        bad(i, line);
      }
    } catch {
      bad(i, line);
    }
  });
  return { records, invalidLines, entries, invalid, startsWithSeparator: text.startsWith('\n') };
}

export interface Reservation {
  readonly path: string;
  /** Path of the signature journal, if the reservation has one. */
  readonly journalPath: string | null;
  /**
   * Appends one record to the signature journal; durable when it returns. Throws
   * EvidenceIoError (earlier records stay intact) or if the reservation has no journal.
   */
  append(record: Record<string, unknown>): void;
  /**
   * Replaces the evidence snapshot atomically (secret guard applied). Throws EvidenceIoError on
   * failure; the previous snapshot stays intact.
   */
  write(value: unknown): void;
  /**
   * Removes the reserved files only if no update or append was ever attempted (they then hold
   * only the placeholder and the journal header); otherwise keeps everything.
   */
  abandon(): void;
  close(): void;
}

/**
 * Creates the evidence destination exclusively with a placeholder (marked `reserved`, never
 * valid evidence) and, with `journal: true`, the signature journal `<path>.journal`. Throws,
 * before anything else happens, if a path exists or cannot be created; an initialization
 * failure releases every descriptor and removes only the files this call created.
 */
export function reserveEvidence(
  path: string,
  placeholder: Record<string, unknown>,
  options: { journal?: boolean } = {},
): Reservation {
  assertOutputAbsent(path);
  const directory = dirname(resolve(path));
  const placeholderData = serialize({
    ...placeholder,
    reserved: true,
    incomplete: true,
    time: new Date().toISOString(),
  });
  const journalPath = options.journal === true ? journalPathOf(path) : null;
  const created: { path: string; ino: bigint }[] = [];
  let evidenceFd: number | undefined;
  let journalFd: number | undefined;
  try {
    try {
      evidenceFd = openSync(path, 'wx', 0o644);
    } catch (error) {
      const code = errnoOf(error);
      throw new RegistryError(
        'INVALID_ARGUMENT',
        code === 'EEXIST'
          ? `${path} exists; existing evidence is preserved (choose a new output path)`
          : `cannot create ${path} (${code})`,
      );
    }
    created.push({ path, ino: fstatSync(evidenceFd, { bigint: true }).ino });
    writeFully(evidenceFd, placeholderData, 0);
    syncFd(evidenceFd);
    if (journalPath !== null) {
      try {
        journalFd = openSync(journalPath, 'ax', 0o644);
      } catch (error) {
        const code = errnoOf(error);
        throw new RegistryError(
          'INVALID_ARGUMENT',
          code === 'EEXIST'
            ? `${journalPath} exists; existing evidence is preserved (choose a new output path)`
            : `cannot create ${journalPath} (${code})`,
        );
      }
      created.push({ path: journalPath, ino: fstatSync(journalFd, { bigint: true }).ino });
      writeFully(
        journalFd,
        journalLine({
          journal: 'solqrypt-signature-journal',
          version: 1,
          evidence: basename(path),
          ...placeholder,
        }),
        null,
      );
      syncFd(journalFd);
    }
    syncDirectory(directory);
  } catch (error) {
    // Remove only the files this call created, identified through their still-open descriptors
    // (no inode reuse possible), then release every descriptor.
    for (const [fd, p] of [
      [evidenceFd, path],
      [journalFd, journalPath],
    ] as const) {
      if (fd !== undefined && p !== null && created.some((c) => c.path === p) && pinnedAt(fd, p)) {
        unlinkQuietly(p);
      }
    }
    closeQuietly(evidenceFd);
    closeQuietly(journalFd);
    throw error;
  }
  // The open descriptor of the current evidence file pins its inode, so identity checks cannot
  // be fooled by inode reuse; after each replacement it is the descriptor of the new file.
  let pin: number | undefined = evidenceFd;
  let touched = false;
  const release = () => {
    closeQuietly(journalFd);
    journalFd = undefined;
    closeQuietly(pin);
    pin = undefined;
  };
  return {
    path,
    journalPath,
    append(record) {
      if (journalFd === undefined) {
        throw new EvidenceIoError(
          journalPath === null ? 'this reservation has no signature journal' : 'journal closed',
          'EBADF',
        );
      }
      const line = journalLine(record);
      touched = true;
      writeFully(journalFd, line, null);
      syncFd(journalFd);
    },
    write(value) {
      if (pin === undefined) {
        throw new EvidenceIoError('reservation closed', 'EBADF');
      }
      const data = serialize(value);
      touched = true;
      const holder: { pin?: number } = { pin };
      try {
        pin = replaceAtomically(path, data, holder);
      } catch (error) {
        // holder.pin is the descriptor of the current file: the previous one if the failure
        // came before the rename, the new one if only the directory flush failed. If a Windows
        // rename released it, pin the file at the path again.
        pin = holder.pin ?? reopenPin(path);
        throw error;
      }
    },
    abandon() {
      if (pin === undefined && journalFd === undefined) {
        return;
      }
      const evidenceOurs = pin !== undefined && pinnedAt(pin, path);
      const journalOurs =
        journalFd !== undefined && journalPath !== null && pinnedAt(journalFd, journalPath);
      release();
      if (touched) {
        return; // something may have been recorded: keep every file
      }
      if (evidenceOurs) {
        unlinkQuietly(path);
      }
      if (journalOurs) {
        unlinkQuietly(journalPathOf(path));
      }
    },
    close() {
      release();
    },
  };
}

/**
 * Writes JSON evidence to a new file in one step (exclusive creation, full write, fsync,
 * directory fsync); refuses existing paths and secret-shaped content. If the write itself fails,
 * the partially written file (created by this call, which held nothing before) is removed.
 */
export function writeEvidenceExclusive(path: string, value: unknown): void {
  const data = serialize(value);
  assertOutputAbsent(path);
  let fd: number | undefined;
  let written = false;
  try {
    try {
      fd = openSync(path, 'wx', 0o644);
    } catch (error) {
      if (errnoOf(error) === 'EEXIST') {
        throw new RegistryError(
          'INVALID_ARGUMENT',
          `${path} exists; existing evidence is preserved (choose a new output path)`,
        );
      }
      throw error;
    }
    writeFully(fd, data, 0);
    written = true;
    syncFd(fd);
  } catch (error) {
    // Incomplete content: remove the file this call created (still open, same inode). Complete
    // content whose flush failed is kept (it may be all there is) and the failure reported.
    if (fd !== undefined && !written && pinnedAt(fd, path)) {
      unlinkQuietly(path);
    }
    closeQuietly(fd);
    throw error;
  }
  closeQuietly(fd);
  // Complete content is never removed; a failed directory flush is still reported.
  syncDirectory(dirname(resolve(path)));
}

/** SHA-256 (hex) of the exact bytes of a file. */
export function fileSha256(path: string): string {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

/** SHA-256 (hex) of a signature set: sorted, newline-joined. */
export function signatureSetSha256(signatures: readonly string[]): string {
  return createHash('sha256')
    .update([...signatures].sort().join('\n'))
    .digest('hex');
}
