/**
 * Whether the compiled SDK in `dist/` can stand for the current sources in `src/`.
 *
 * Some tests run the SDK in a child process from `dist/` (for example on Windows, where a loaded
 * native addon stays locked until its process exits, and where Node.js's type stripping cannot run
 * the SDK sources directly because they use TypeScript parameter properties). `npm test` does not
 * build `dist/`, so a missing or stale build would make those tests exercise other code than the
 * sources under review. This check refuses that: every source file must have its compiled file,
 * and no compiled file may be older than its source.
 *
 * It compares modification times, so it detects a forgotten `npm run build` after a source
 * change; it cannot prove that `dist/` was compiled from these exact bytes (a file restored with
 * an old timestamp is not noticed). A failure only ever asks for a rebuild: it never skips a test.
 */
import { existsSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

export function compiledSdkProblems(sourceDirectory: string, distDirectory: string): string[] {
  const problems: string[] = [];
  if (!existsSync(distDirectory)) {
    return [`${distDirectory} does not exist`];
  }
  const sources = (readdirSync(sourceDirectory, { recursive: true }) as string[])
    .filter((name) => name.endsWith('.ts') && !name.endsWith('.d.ts'))
    .sort();
  for (const name of sources) {
    const source = join(sourceDirectory, name);
    const compiled = join(distDirectory, `${name.slice(0, -'.ts'.length)}.js`);
    if (!existsSync(compiled)) {
      problems.push(`${relative(distDirectory, compiled)} is missing`);
    } else if (statSync(compiled).mtimeMs < statSync(source).mtimeMs) {
      problems.push(`${relative(distDirectory, compiled)} is older than its source`);
    }
  }
  return problems;
}
