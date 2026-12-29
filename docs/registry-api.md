# Registry API guide

**Experimental, private, unpublished.** This guide documents the existing
`@solqrypt/registry` and `@solqrypt/sdk` API surface, not a stable release
contract. M6.3 is limited to a private local developer preview. The Rev8
native Devnet Alpha is closed; the corrected M6 source has not run on public
Devnet. HOLD DEVNET remains in force. See the [Developer Quick Start](developer-quickstart.md).

## SDK foundation

The SDK root exports algorithm metadata (`ALGORITHMS`, `isAlgorithmName`,
`parseAlgorithmName`), validation (`assertLength`, `expectedLength`,
`assertContext`), errors (`SolQryptError`) and public types including `Backend`,
`SignatureScheme`, `KeyEncapsulation`, `KeyPair`, `PrivateKeyHandle` and
`Keystore`. This entry point does not perform cryptography.

Select the backend through `@solqrypt/sdk/node` (`loadNodeBackend`) or
`@solqrypt/sdk/wasm` (`loadWasmBackend`). The WASM caller supplies the installed
glue and module. `Backend.runtime` identifies the runtime, and
`capabilities()` reports its known, implemented, available and
runtime-supported algorithms. `signatureScheme`, `keyEncapsulation` and
`keystore` expose the corresponding Rust-backed operations. See
[Runtimes](runtimes.md) for algorithm support and private handle lifetime.

## 1. Configure the client

`RegistryClient.create(config)` checks the endpoint, cluster genesis and
program identity before signing. For the private preview, require these
configuration values:

| Field                       | Local preview requirement                                                           |
| --------------------------- | ----------------------------------------------------------------------------------- |
| `endpoint`                  | Explicit loopback HTTP(S) endpoint of the disposable validator                      |
| `cluster`                   | `localnet`                                                                          |
| `programId`                 | Explicit local deployed program address                                             |
| `expectedProgramDataSha256` | Expected SHA-256 of the local ELF bytes, not a value learned only from the same RPC |
| `commitment`                | Explicit commitment appropriate to the workflow; record it                          |

The client requires the expected ProgramData hash for the Devnet profile;
the localnet type allows it to be omitted, but the preview requires it.
`recheck()` repeats the network/program checks. An optional `crossCheckRpc`
checks agreement on genesis and program identity, not all read results.
Mainnet is rejected; no Mainnet program build exists. The local preview
must not use a remote or public endpoint.

A malicious RPC may misrepresent state even if it reports consistent cluster
and program metadata. Program upgradeability remains a separate trust
assumption. The checks are not a security audit or an assurance of finality
beyond the RPC and the selected commitment.

## 2. Bind authorization

Use `backend.signatureScheme('ML-DSA-65')` and a generated ephemeral key
pair for local testing. The existing `backendAuthorizer` accepts that scheme
and pair plus a binding:

```ts
const authorizer = backendAuthorizer(scheme, keyPair, {
  networkId: client.networkId,
  programId: client.programId,
  owner: owner.address,
});
```

This fragment assumes an already configured local client and an existing
disposable local `TransactionSigner` named `owner`. Supply all three binding
values; owner is optional in the underlying binding type but mandatory for
the preview. Keep the opaque key handle alive while the authorizer is used;
destroy it when finished. Classical owner, payer and submitter identities
are separate from the ML-DSA-65 key. They still authorize Solana transactions
using the ordinary transaction layer. Use only synthetic local roles.

The current registry protocol accepts ML-DSA-65, with a 162-byte canonical
registry message, a 1,952-byte public key and 3,309-byte signature. Use the
existing high-level API and authorizer rather than assembling a new message
or signing protocol. These sizes are encoding constraints, not new
cryptographic guarantees.

## 3. Recommended workflow

| API                                           | Purpose and condition                                                       |
| --------------------------------------------- | --------------------------------------------------------------------------- |
| `estimateEnrollmentCost()`                    | Estimate rent and fees; not an actual charge or guarantee                   |
| `planEnrollment(owner, publicKey)`            | Read validated enrollment state; `publicKey` is the ML-DSA public-key bytes |
| `enroll({ owner, payer, authorizer })`        | Enroll or resume; inspect the returned activation and identity              |
| `createCounter({ owner, payer })`             | Create the counter for an active identity; owner is an address              |
| `increment({ owner, submitter, authorizer })` | Authorize a counter increment; inspect the outcome                          |
| `revoke({ owner, submitter, authorizer })`    | Terminal revocation; inspect the outcome                                    |
| `resolve(outcome)`                            | Read-only check of an ambiguous operation; no signing or sending            |
| `closeStage({ identity, payer })`             | Close an existing eligible stage; rent returns to the payer                 |
| `closeRevoked({ owner })`                     | Close eligible revoked key and precomputation material; owner is a signer   |

Use fresh, funded local roles only. Do not guess retry or cleanup needs;
use the existing validated state queries and receipt information. The
identity and counter are not closed by `closeRevoked`. Revocation does
not implement key rotation or wallet recovery.

`EnrollmentResult.activation` may be null (no activation submitted during
this call), and `identity` may be null when a coherent read is not available.
An activation outcome or identity field alone does not establish that the
fresh preview workflow completed. Require confirmed activation and a coherent
active identity before advancing a fresh enrollment example. For a resumed
workflow, inspect existing state and the recorded attempt rather than
assuming that a null activation indicates success.

## 4. Treat outcomes explicitly

`OperationOutcome` is a discriminated union:

| Kind                  | Interpretation                                                                                                          |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `confirmed`           | One of our transaction signatures succeeded at the configured commitment; retain its signature, slot, receipt and nonce |
| `rejected`            | The operation was refused; consult the structured error and state, do not automatically repeat                          |
| `ambiguous`           | Landing or status is uncertain; preserve the pending operation and resolve read-only                                    |
| `consumed-externally` | The nonce was consumed without observed success of one of our signatures; do not report our operation as successful     |

`PendingOperation` holds reconciliation metadata for an ambiguous outcome.
`resolve` only re-queries; it can still return ambiguous. Stop state-changing
work pending review rather than signing a new authorization or automatically
sending again. Existing advanced prepared-authorization APIs remain
available but are outside the preview example.

For confirmed outcomes, `PostStateObservation` has an independent status:

- `observed`: coherent account snapshot at or after the receipt slot;
  includes the identity status and sequence, a counter for an increment,
  and `includesLaterOperations` when appropriate.
- `stale`: snapshot predates the receipt or is not mutually coherent; no
  post-state values are provided.
- `unavailable`: read or validation failed; no post-state values are
  provided.

A stale or unavailable observation does not undo a successful receipt.
Likewise, sequence advancement or a later account read is not proof of
success of our transaction. Stop the local demo if the expected coherent
post-state cannot be established, without resubmitting a confirmed operation.

## 5. Errors, types and further reading

Use the exported `RegistryError`, `isRegistryError` and `RegistryErrorCode`
to classify failures. Errors and events redact external text, but avoid
logging unreviewed RPC responses, credential-bearing URLs, key material
or environment variables. Redaction is a safeguard, not a guarantee.

The public client configuration, enrollment, outcome and receipt types
are exported by the package root. The root also exports advanced account
decoders, address helpers, instruction builders and staging/planning
functions; use the [Registry README](../sdk/registry/README.md) and actual
source exports for their definitions. They do not form a new stable protocol
or imply Registry browser/bundler support.

The project has no independent full security audit or FIPS certification.
The additional authorization controls application-owned state, not the
underlying Solana transaction signature, wallet or consensus. The program
remains upgradeable; there is no real-value custody recommendation.
