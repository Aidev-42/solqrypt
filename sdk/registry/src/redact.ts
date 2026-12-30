/**
 * Redaction of text that comes from outside the client (RPC error messages, program and
 * simulation logs) before it is stored in an error or passed to an event handler.
 *
 * The client never handles secrets itself: ML-DSA private keys stay in Rust-owned handles, and
 * Solana signers are opaque `TransactionSigner` objects. Redaction is a second line of defence
 * against secrets that external tools print (for example the Solana CLI prints a 12-word
 * recovery phrase for an intermediate buffer account when a deployment fails). It
 * over-redacts by design: a long run of lowercase words, a 64-number array, a long base58
 * string, a long hexadecimal or base64 blob and a PEM private key are replaced.
 *
 * @packageDocumentation
 */

const MAX_LINE_CHARS = 512;
const MAX_LINES = 64;

const PEM_PRIVATE_KEY =
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g;
// A run of 12 or more words of 3 to 8 lowercase letters (BIP-39 English words have 3 to 8).
const WORD_RUN = /(?<![A-Za-z])(?:[a-z]{3,8}[\s,]+){11,}[a-z]{3,8}(?![A-Za-z])/g;
// A JSON-style array of 32 or more small integers (keypair files hold 64).
const BYTE_ARRAY = /\[\s*(?:\d{1,3}\s*,\s*){31,}\d{1,3}\s*\]/g;
// Base58 strings of 80 or more characters (64-byte secret keys encode to 87 or 88).
const LONG_BASE58 = /(?<![1-9A-HJ-NP-Za-km-z])[1-9A-HJ-NP-Za-km-z]{80,}(?![1-9A-HJ-NP-Za-km-z])/g;
// Hexadecimal strings of 64 or more characters (32-byte seeds and longer).
const LONG_HEX = /(?<![0-9a-fA-F])[0-9a-fA-F]{64,}(?![0-9a-fA-F])/g;
// Base64 blobs of 120 or more characters (serialized transactions, account data).
const LONG_BASE64 = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/=])/g;
const PHRASE_LABEL = /\b(seed phrase|recovery phrase|mnemonic|secret key|private key)\b[^\n]*/gi;

/** Redacts one piece of external text. Pure and idempotent. */
export function redactText(text: string): string {
  let out = text
    .replace(PEM_PRIVATE_KEY, '[REDACTED private key]')
    .replace(PHRASE_LABEL, '$1 [REDACTED]')
    .replace(WORD_RUN, '[REDACTED word sequence]')
    .replace(BYTE_ARRAY, '[REDACTED byte array]')
    .replace(LONG_BASE58, '[REDACTED base58]')
    .replace(LONG_HEX, '[REDACTED hex]')
    .replace(LONG_BASE64, '[REDACTED base64]');
  if (out.length > MAX_LINE_CHARS * 4) {
    out = `${out.slice(0, MAX_LINE_CHARS * 4)} [truncated]`;
  }
  return out;
}

/** Redacts and bounds a list of log lines. */
export function redactLogs(lines: readonly string[] | null | undefined): readonly string[] {
  if (!lines) {
    return [];
  }
  const kept = lines.slice(0, MAX_LINES).map((line) => {
    const redacted = redactText(line);
    return redacted.length > MAX_LINE_CHARS
      ? `${redacted.slice(0, MAX_LINE_CHARS)} [truncated]`
      : redacted;
  });
  if (lines.length > MAX_LINES) {
    kept.push(`[${String(lines.length - MAX_LINES)} more lines omitted]`);
  }
  return Object.freeze(kept);
}

/** A short, redacted description of an unknown thrown value (never its stack or cause chain). */
export function describeExternalError(error: unknown): string {
  if (error instanceof Error) {
    return redactText(`${error.name}: ${error.message}`);
  }
  if (typeof error === 'string') {
    return redactText(error);
  }
  try {
    return redactText(
      JSON.stringify(error, (_key, value: unknown) =>
        typeof value === 'bigint' ? value.toString() : value,
      ),
    );
  } catch {
    return 'unserializable error';
  }
}
