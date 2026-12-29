# Cleanup and upgrade-authority procedures (prepared, not executed)

None of these steps is part of the acceptance run, and none was executed against Devnet in
Phase 0 (the local rehearsal exercises them on loopback). Each state-changing step needs its own
review and its own typed approval, bound to the action, the cluster and the endpoint host. Both
scripts work from the **deployment intent** (`deploy-intent.json`) that `deploy-devnet.sh` writes
before anything is sent — no deployment evidence is needed — and re-check the endpoint (no
Mainnet; https), the complete genesis hash and the endpoint host against it. The chain state is
classified by `recovery.ts` from `finalized` reads; an RPC error is never taken as absence, and a
state still settling is reported as `pending` and blocks every action.

## What the acceptance run already cleans up

| Account                                  | Owner    | Cleanup                                   | Rent                     |
| ---------------------------------------- | -------- | ----------------------------------------- | ------------------------ |
| Deployment buffer                        | deployer | Consumed by the deploy instruction        | Returned to the deployer |
| Owner A key, precomputation              | owner A  | `CloseRevoked` after revocation (D6)      | Returned to owner A      |
| Owner A stage                            | owner A  | `CloseStage` (D6)                         | Returned to owner A      |
| Relayer stage                            | relayer  | `CloseStage` (D6)                         | Returned to the relayer  |
| Owner B key                              | owner B  | `Cancel` of the interrupted enrollment    | Returned to owner B      |
| Owner B stage                            | owner B  | `CloseStage`                              | Returned to owner B      |
| Identity (A: REVOKED; B: EMPTY), counter | —        | None (tombstones; no closing instruction) | Stays locked             |
| Program, ProgramData                     | deployer | None (see "Closing the program")          | Stays locked             |

The run's evidence is never deleted by cleanup; addresses and signatures remain verifiable.

## Cleanup and recovery (`cleanup-devnet.sh`)

```bash
I=devnet-run/deploy/deploy-intent.json      # also in "$K"/deploy-intent-<PROGRAM_ID>-<UTC time>.json

# Read-only: state, buffer owner/authority/chunks, program hash and authority, next step
bash sdk/registry/devnet/cleanup-devnet.sh plan --keys "$K" --intent "$I"

# Interrupted during the upload (buffer-partial / buffer-complete): resume with a fresh
# deployment preflight (a new, timestamped file; at most 60 minutes old) ...
PF_DEPLOY="preflight-deploy-$(date -u +%Y%m%dT%H%M%SZ).json"
node sdk/registry/devnet/preflight.ts --purpose deploy --url https://api.devnet.solana.com \
  "${ROLES[@]}" --out "$PF_DEPLOY"
bash sdk/registry/devnet/deploy-devnet.sh --keys "$K" --preflight "$PF_DEPLOY" \
  --evidence-dir devnet-run/deploy --resume        # phrase: RESUME DEPLOY <ID> IN DEVNET AT <host>

# ... or close THIS run's buffer (phrase: CLOSE BUFFER <ADDRESS> IN DEVNET AT <host>)
bash sdk/registry/devnet/cleanup-devnet.sh close-buffer --keys "$K" --intent "$I" <BUFFER_ADDRESS>

# Interrupted after a successful deployment, before its evidence (state deployed): read-only
bash sdk/registry/devnet/cleanup-devnet.sh recover-evidence --keys "$K" --intent "$I" \
  --evidence-dir devnet-run/deploy
```

- `--resume` requires the evidence directory of the interrupted deployment, an identical intent
  (mode, endpoint, genesis, program, buffer, keys, build) and a buffer of this run whose written
  chunks all equal the build; a differing chunk (`buffer-inconsistent`) is never resumed.
- `close-buffer` accepts only the intent's buffer (= `buffer.json`), owned by loader-v3, with one
  of this run's keys as authority; it re-reads the state afterwards. There is no "close all
  buffers" mode.
- `recover-evidence` writes `deploy-evidence.json` from the intent and the buffer's history; an
  existing evidence file is never overwritten. The deployer's cost is marked as not measured.

### Closing the program (irreversible; not planned)

```bash
#   phrase: CLOSE PROGRAM <PROGRAM_ID> PERMANENTLY IN DEVNET AT <host>   (state must be deployed)
bash sdk/registry/devnet/cleanup-devnet.sh close-program --keys "$K" --intent "$I" <PROGRAM_ID>
```

This returns the program and ProgramData rent (about 0.25 SOL at 2,575 lamports/byte) to the
deployer, but the program ID can never be used again and the deployed program stops being
inspectable on-chain. The evidence keeps its signatures, but D2 can no longer be re-checked.
Recommended only after the evidence has been accepted and archived.

## Upgrade authority (`upgrade-authority.sh`)

Decision E9: the Devnet program stays upgradeable, controlled by the disposable
`upgrade-authority` key created for the run. It holds no SOL and signs only deployments and
upgrades.

```bash
# Read-only
bash sdk/registry/devnet/upgrade-authority.sh show --keys "$K" --intent "$I"

# Hand over to another disposable key the owner holds (mode 600).
#   phrase: TRANSFER UPGRADE AUTHORITY OF <PROGRAM_ID> TO <NEW_AUTHORITY> IN DEVNET AT <host>
bash sdk/registry/devnet/upgrade-authority.sh transfer --keys "$K" --intent "$I" \
  --new-authority NEW.json
```

The new authority must sign the transfer (its keypair file is required), so the authority can
never be assigned to an address nobody controls. No script offers `--final` (immutable program):
it is irreversible and outside the P5 decisions. Upgrading the program is out of scope for P5;
any upgrade would need a new reviewed build, a new preflight and a new D2 record.

## Losing a key

- Upgrade authority lost: the program can no longer be upgraded or closed; it keeps running.
  No action is possible; record it in the evidence.
- Deployer lost: an unfinished buffer cannot be closed; its rent stays locked.
- Owner or relayer lost: the scenario cannot continue; accounts stay as the evidence shows.
  In every case the key directory is a Devnet-only, single-run set: create a new run rather than
  recovering keys.
