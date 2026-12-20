/**
 * Runs an ES module in a separate Node.js process, with a timeout, so that a regression that
 * blocks (for example on a FIFO) shows up as a failed test instead of hanging the test run.
 *
 * The child can import the SDK's TypeScript sources directly: Node.js strips the type annotations
 * itself (Node.js 22.18 and later, 24, 26), and a small resolution hook, registered with
 * `module.registerHooks` and written to the temporary directory, maps the sources' `./x.js`
 * specifiers to `./x.ts`. Nothing is installed or downloaded.
 */
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const SRC_DIRECTORY = fileURLToPath(new URL('../../src/', import.meta.url));

const HOOK = `import { registerHooks } from 'node:module';
registerHooks({
  resolve(specifier, context, nextResolve) {
    try {
      return nextResolve(specifier, context);
    } catch (error) {
      if (specifier.startsWith('.') && specifier.endsWith('.js')) {
        return nextResolve(specifier.slice(0, -3) + '.ts', context);
      }
      throw error;
    }
  },
});
`;

export interface ChildResult {
  readonly timedOut: boolean;
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
}

/** The file URL of a source module, for `import()` in the child. */
export function sourceUrl(relativePath: string): string {
  return pathToFileURL(join(SRC_DIRECTORY, relativePath)).href;
}

/** Writes `source` to `<directory>/<name>.mjs` and runs it with the hook. */
export function runTsChild(
  directory: string,
  name: string,
  source: string,
  args: readonly string[] = [],
  timeoutMs = 20_000,
): ChildResult {
  const hook = join(directory, 'ts-resolve-hook.mjs');
  writeFileSync(hook, HOOK);
  const file = join(directory, `${name}.mjs`);
  writeFileSync(file, source);
  const result = spawnSync(
    process.execPath,
    ['--disable-warning=ExperimentalWarning', '--import', pathToFileURL(hook).href, file, ...args],
    { encoding: 'utf8', timeout: timeoutMs },
  );
  return {
    timedOut: (result.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT',
    status: result.status,
    stdout: result.stdout,
    stderr: result.stderr,
  };
}
