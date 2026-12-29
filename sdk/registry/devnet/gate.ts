/**
 * Gate helpers for the shell scripts — pure, no network, no keys.
 *
 *   node sdk/registry/devnet/gate.ts approval-phrase --mode <MODE> --url <URL> --action "<ACTION>"
 *     prints the exact phrase the operator must type, bound to action, cluster and endpoint.
 *
 *   node sdk/registry/devnet/gate.ts check-preflight --preflight preflight.json --purpose deploy \
 *     --mode <MODE> --url <URL> --genesis <HASH> --sha256 <HEX> --program-id <ID> \
 *     --deployer <ID> --owner-a <ID> --relayer <ID> --owner-b <ID>
 *     exits 0 only if the stored preflight is acceptable now (F12); prints each problem.
 *
 *   node sdk/registry/devnet/gate.ts check-genesis --mode <MODE> --genesis <HASH>
 *     exits 0 only if the complete genesis hash is the one MODE requires (Devnet; or a local
 *     validator, never Devnet, Mainnet or testnet).
 *
 * MODE is devnet, rehearsal-devnet-elf or rehearsal-localnet.
 */
import { readFileSync } from 'node:fs';

import { RegistryError } from '@solqrypt/registry';

import { approvalPhrase, assertProfileGenesis, profileFor, type RunMode } from './common.ts';
import { validatePreflightRecord, type RoleName } from './preflight.ts';

function arg(argv: readonly string[], name: string): string {
  const i = argv.indexOf(`--${name}`);
  const v = i >= 0 ? argv[i + 1] : undefined;
  if (v === undefined) {
    throw new RegistryError('INVALID_ARGUMENT', `missing --${name}`);
  }
  return v;
}

function mode(argv: readonly string[]): RunMode {
  const m = arg(argv, 'mode');
  if (m !== 'devnet' && m !== 'rehearsal-devnet-elf' && m !== 'rehearsal-localnet') {
    throw new RegistryError('INVALID_ARGUMENT', 'unknown mode');
  }
  return m;
}

function main(argv: readonly string[]): number {
  const command = argv[2];
  if (command === 'approval-phrase') {
    console.log(approvalPhrase(arg(argv, 'action'), profileFor(mode(argv)), arg(argv, 'url')));
    return 0;
  }
  if (command === 'check-genesis') {
    assertProfileGenesis(arg(argv, 'genesis'), profileFor(mode(argv)));
    console.log(`genesis accepted for ${mode(argv)}`);
    return 0;
  }
  if (command === 'check-preflight') {
    const purpose = arg(argv, 'purpose');
    if (purpose !== 'deploy' && purpose !== 'accept') {
      throw new RegistryError('INVALID_ARGUMENT', '--purpose must be deploy or accept');
    }
    const roles: Partial<Record<RoleName, string>> = {};
    for (const r of ['deployer', 'owner-a', 'relayer', 'owner-b'] as const) {
      const i = argv.indexOf(`--${r}`);
      const v = i >= 0 ? argv[i + 1] : undefined;
      if (v !== undefined) {
        roles[r] = v;
      }
    }
    let record: unknown;
    try {
      record = JSON.parse(readFileSync(arg(argv, 'preflight'), 'utf8'));
    } catch {
      console.error('REFUSED: preflight: unreadable or not JSON');
      return 1;
    }
    const problems = validatePreflightRecord(record, {
      purpose,
      mode: mode(argv),
      url: arg(argv, 'url'),
      genesisHash: arg(argv, 'genesis'),
      programSha256: arg(argv, 'sha256'),
      programId: arg(argv, 'program-id'),
      roles,
      now: new Date(),
    });
    if (problems.length > 0) {
      console.error(`REFUSED: preflight: ${problems.join('; ')}`);
      return 1;
    }
    const r = record as { time: string };
    console.log(`preflight ${r.time}: ready for ${purpose}`);
    return 0;
  }
  throw new RegistryError('INVALID_ARGUMENT', 'unknown command');
}

try {
  process.exit(main(process.argv));
} catch (error) {
  const code = error instanceof RegistryError ? `${error.code}: ` : '';
  console.error(`REFUSED ${code}${error instanceof Error ? error.message : String(error)}`);
  process.exit(2);
}
