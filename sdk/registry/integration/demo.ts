/**
 * M5.6 P4 developer demonstration: the full registry lifecycle on a local validator.
 *
 *   AGAVE_BIN=... bash sdk/registry/integration/run-local.sh /tmp/demo-evidence demo
 *
 * or, against a validator you started and a program you deployed yourself:
 *
 *   node sdk/registry/integration/demo.ts --url http://127.0.0.1:8899 --program <PROGRAM_ID> \
 *     --program-sha256 <SHA-256 of registry-v3-localnet.so> --out /tmp/demo.json
 *
 * Steps: fresh owner and ML-DSA-65 key; enrollment with proof of possession (activation);
 * counter; three increments submitted by a relayer; revocation; rent recovery. Every step is a
 * real validator transaction; nothing is mocked.
 */
import { RegistryError } from '@solqrypt/registry';

import {
  client,
  environment,
  fundedSigner,
  loadBackend,
  parseArgs,
  syntheticIdentity,
  writeEvidence,
} from './harness.ts';

const args = parseArgs(process.argv);
const env = environment(args);
const log = (line: string) => {
  console.log(line);
};
const lamportsToSol = (v: bigint) => `${(Number(v) / 1e9).toFixed(6)} SOL`;

const registry = await client(env, env.rpc);
log(
  `connected: localnet, program ${args.program} (ProgramData SHA-256 checked); ML-DSA-65 backend: ${args.backend}`,
);
const cost = await registry.estimateEnrollmentCost();
log(
  `estimated enrollment: ${String(cost.transactions)} transactions, rent ${lamportsToSol(
    Object.values(cost.rentLamports).reduce((a, b) => a + b, 0n),
  )}`,
);

const id = await syntheticIdentity(env);
const relayer = await fundedSigner(env, 5n);
const steps: unknown[] = [];
try {
  log(`owner ${id.owner.address}; relayer ${relayer.address}`);
  const enrolled = await registry.enroll({
    owner: id.owner,
    payer: id.owner,
    authorizer: id.authorizer,
  });
  log(
    `enrolled: ${String(enrolled.transactions.length)} transactions, activation ${
      enrolled.activation?.kind ?? 'none'
    }, identity ${enrolled.identity?.address ?? '(not observed)'}`,
  );
  steps.push({ step: 'enroll', result: enrolled });

  const counter = await registry.createCounter({ owner: id.owner.address, payer: id.owner });
  log(`counter created in slot ${String(counter.slot)}`);
  steps.push({ step: 'create counter', result: counter });

  for (let i = 1; i <= 3; i += 1) {
    const outcome = await registry.increment({
      owner: id.owner.address,
      submitter: relayer,
      authorizer: id.authorizer,
    });
    if (outcome.kind !== 'confirmed') {
      throw new Error(`increment ${String(i)}: ${outcome.kind}`);
    }
    const seen =
      outcome.observation.status === 'observed'
        ? `counter ${String(outcome.observation.counter)} at slot ${String(outcome.observation.contextSlot)}`
        : `observation ${outcome.observation.status}`;
    log(
      `increment ${String(i)}: confirmed in slot ${String(outcome.slot)}, ${String(outcome.receipt.computeUnits)} CU, ${seen}`,
    );
    steps.push({ step: `increment ${String(i)}`, result: outcome });
  }

  const revoked = await registry.revoke({
    owner: id.owner.address,
    submitter: relayer,
    authorizer: id.authorizer,
  });
  log(`revocation: ${revoked.kind}`);
  steps.push({ step: 'revoke', result: revoked });
  try {
    await registry.increment({
      owner: id.owner.address,
      submitter: relayer,
      authorizer: id.authorizer,
    });
    throw new Error('an increment after revocation was not refused');
  } catch (error) {
    if (!(error instanceof RegistryError) || error.code !== 'REVOKED') {
      throw error;
    }
    log('increment after revocation: refused (REVOKED), nothing signed or sent');
  }

  const before = (await env.kit.getBalance(id.owner.address).send()).value;
  const closed = await registry.closeRevoked({ owner: id.owner });
  const after = (await env.kit.getBalance(id.owner.address).send()).value;
  log(
    `rent recovered: ${lamportsToSol(after - before)} (fee ${String(closed.feeLamports)} lamports)`,
  );
  steps.push({ step: 'close revoked', result: closed, balanceBefore: before, balanceAfter: after });
  log(
    `ML-DSA signatures made by the authorizer: ${String(id.authorizer.signed)} (1 proof, 3 increments, 1 revocation)`,
  );
  writeEvidence(args.out, {
    backend: args.backend,
    sdkRuntime: (await loadBackend(args.backend)).runtime,
    program: args.program,
    owner: id.owner.address,
    steps,
    signed: id.authorizer.signed,
  });
} finally {
  id.destroy();
}
