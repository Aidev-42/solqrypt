/**
 * Shared set-up for the tests that run scripts/build-node-addon.mjs against stub programs in a
 * fake repository (milestone M4.2.1b phase 2).
 *
 * Since phase 2 the build pins its output in a local integrity manifest, which needs the
 * manifest generator, the target table and an SDK package.json in the fake repository, and an
 * artifact that is a binary of the host target. The stub "addons" are SYNTHETIC: a 20-byte ELF
 * header prefix (64-bit, little-endian, x86-64) followed by a text marker. They are not loadable
 * libraries and prove nothing about a real build.
 */
import { copyFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

/** Every script that build-node-addon.mjs imports, directly or indirectly. */
export const NATIVE_BUILD_SCRIPTS = [
  'build-node-addon.mjs',
  'linux-strip.mjs',
  'native-build-command.mjs',
  'native-lock.mjs',
  'native-manifest.mjs',
  'native-publication.mjs',
  'native-targets.mjs',
  'remap-paths.mjs',
] as const;

/** `printf` octal escapes for the synthetic ELF x86-64 header prefix (as written in a shell script). */
export const STUB_ELF_PRINTF =
  '\\177ELF\\002\\001\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\\003\\000\\076\\000';

/** The same 20 bytes. */
export const STUB_ELF_HEADER = Buffer.from([
  0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x03, 0x00, 0x3e, 0x00,
]);

/** The version written into the fake SDK package.json. */
export const STUB_SDK_VERSION = '0.1.0';

/** Copies the build scripts and writes the SDK package.json into a fake repository root. */
export function prepareFakeRepository(
  fakeRoot: string,
  scripts: string,
  extraScripts: readonly string[] = [],
): void {
  mkdirSync(join(fakeRoot, 'scripts'), { recursive: true });
  for (const name of [...NATIVE_BUILD_SCRIPTS, ...extraScripts]) {
    copyFileSync(join(scripts, name), join(fakeRoot, 'scripts', name));
  }
  mkdirSync(join(fakeRoot, 'sdk', 'typescript'), { recursive: true });
  writeFileSync(
    join(fakeRoot, 'sdk', 'typescript', 'package.json'),
    `${JSON.stringify({ name: '@solqrypt/sdk', version: STUB_SDK_VERSION, private: true })}\n`,
  );
}

/** True when the build on this host writes a local manifest (Linux x64 with glibc). */
export function hostWritesLocalManifest(): boolean {
  const header = (process.report.getReport() as { header?: { glibcVersionRuntime?: unknown } })
    .header;
  return (
    process.platform === 'linux' &&
    process.arch === 'x64' &&
    typeof header?.glibcVersionRuntime === 'string'
  );
}
