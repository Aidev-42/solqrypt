# Devnet security checklist (M5.6 P5)

Tick every item before the step it belongs to. A "no" stops the run.

## Before anything is funded

- [ ] The repository is at the reviewed P5 state (patch applied on `60ddbb1`, SHA256SUMS of the
      delivery verified).
- [ ] `bash experiments/sbf/registry-v3/build.sh` reproduces
      `a1d075c4f141542213ae4b7e4dd15d5ee16aac16a4d8c64f196aec6951fb4324` for
      `registry-v3-devnet.so`; the localnet build (`66a4c1b2…a6bc`) is not used.
- [ ] Agave CLI is v4.4.2 (`solana --version` → `solana-cli 4.4.2 (src:1def29ed…`).
- [ ] `check-prereqs.sh` (and `check-prereqs.ps1` on Windows) report no FAIL.
- [ ] The keypairs were created by `new-identities.sh` on this machine, for this run only:
      directory mode 700, files mode 600, outside the repository, never copied to a cloud
      folder, chat, ticket or the delivery.
- [ ] No keypair holds or ever held Mainnet funds; no key is reused from another project.
- [ ] No recovery phrase was displayed or written (the script runs the keygen silently and keeps
      no BIP-39 passphrase).
- [ ] The RPC URL is `https://api.devnet.solana.com` or another HTTPS Devnet endpoint without
      credentials in the URL; nothing names Mainnet.

## Funding

- [ ] The preflight ran with every role's public address and reported the exact peak SOL per role
      at the live rent.
- [ ] Devnet SOL obtained by the owner from the faucet (no tool requests airdrops on Devnet).
- [ ] Each role holds at least its peak; the recommended amounts leave a 25 % margin.

## Deployment (`deploy-devnet.sh`)

- [ ] Independent review approved the deployment.
- [ ] Deployment preflight (`--purpose deploy`) `status: ready`: all four roles configured and
      funded, program ID confirmed unused at `finalized` (not an RPC error), no blocker; at most
      60 minutes old, not in the future; same endpoint host, genesis, binary, program ID and
      roles (checked by `gate.ts check-preflight`).
- [ ] Every preflight attempt wrote a new, timestamped file (`PF_DEPLOY`, `PF_ACCEPT`); the
      deployment used the latest ready one. Output files are never overwritten.
- [ ] SIMD-0500 state noted (active or not; the build is sBPF v3 either way).
- [ ] The approval phrase `DEPLOY <PROGRAM_ID> IN DEVNET AT <host>` was typed after reading the
      summary (cluster, endpoint, genesis, binary hash, upgrade authority, fee payer, buffer).
- [ ] `deploy-intent.json` exists in the evidence directory and next to the keys before the
      deployment starts (recovery needs nothing else).
- [ ] After deployment: the dumped program hash equals the build; the acceptance preflight
      reports "deployed with exactly this build"; the upgrade authority is the disposable key.
- [ ] If the deployment was interrupted: `cleanup-devnet.sh plan` first; never a new buffer;
      `--resume` only for `buffer-partial`/`buffer-complete`, `close-buffer` otherwise,
      `recover-evidence` for `deployed`; nothing while `pending`; stop on `foreign`.

## Acceptance (`acceptance-devnet.ts`)

- [ ] Acceptance preflight (`--purpose accept`) ready; the run itself stops before any write if
      D1, D2 or the network binding fails (the refusal is recorded with zero transactions).
- [ ] `--approve` is `RUN ACCEPTANCE ON <PROGRAM_ID> IN DEVNET AT <host>`.
- [ ] The `--out` path is new and its directory exists and is writable (checked and reserved
      before anything is read or sent). If the run was interrupted, `recover-signatures.ts`
      reconciled every recorded signature from the reserved file and its journal
      (`<out>.journal`) before anything else, and reported `evidence completeness: VERIFIED`
      and `outcome: COMPLETE` (exit 0; any `finalized-failed` signature is explained) or
      `EMPTY_RUN` (exit 4). Any other outcome (`UNRESOLVED`, `EVIDENCE_INCOMPLETE`,
      `EVIDENCE_MISSING`, `REFUSED`) stops the procedure for a maintainer decision. An
      `expired-inclusion-unknown` signature is never taken as "did not land" (the
      `history diagnostics` line is information only), and nothing is re-signed or
      rebroadcast. The output and its journal are on the WSL2 Linux
      file system (not `/mnt/c`); the journal is kept with the evidence.
- [ ] The evidence records the network binding of both keys: network `devnet`, probe signed,
      other network refused (`AUTHORIZER_REFUSED`), Mainnet refused (`MAINNET_REJECTED`).
- [ ] Landed failures (`--allow-landed-failures`) only if the review approved them.
- [ ] The client never re-signs ambiguous operations; an interrupted run is investigated, not
      re-run blindly (the evidence of a partial run is kept).
- [ ] All eight gates PASS; `verify-evidence.ts` reports PASS, single-program topology,
      0 problems at `finalized` (empty or incomplete evidence never passes), including the decoded
      deployment: one buffer creation, Writes covering every byte of the pinned binary, one deploy.
- [ ] The public report was generated with the verification record of exactly these evidence
      files (the report refuses any other record; digests are printed in the report).
- [ ] Every output path was new; no evidence file was overwritten (the tools refuse existing
      paths).

## Evidence and publication

- [ ] Evidence files and the report contain only public data (addresses, signatures, hashes,
      slots, sizes, compute units, fees, results); the secret guard passed.
- [ ] Every signature in the report has a `?cluster=devnet` Explorer link and nothing points to
      Mainnet.
- [ ] Nothing is committed, pushed or published before review of the evidence.

## Afterwards

- [ ] Cleanup and authority changes only through `cleanup-devnet.sh` / `upgrade-authority.sh`,
      each after its own review; never `--final`.
- [ ] The run's key directory is deleted (or kept offline) once the evidence is accepted.
