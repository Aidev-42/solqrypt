/**
 * `@solqrypt/registry` — experimental TypeScript client for the SolQrypt ML-DSA-65 key registry
 * (milestone M5.6). Local validator and Devnet only; Mainnet is rejected.
 *
 * ML-DSA-65 signing and verification are performed by `@solqrypt/sdk` (Rust core through the
 * native addon or WebAssembly). Solana addresses, PDAs, transaction encoding, Ed25519 transaction
 * signing and RPC come from `@solana/kit`. This package implements no cryptographic primitive.
 *
 * Not audited, not formally verified, not production ready.
 *
 * @packageDocumentation
 */

export * from './constants.js';
export {
  RegistryError,
  REGISTRY_ERROR_CODES,
  PRECOMPUTE_ERROR_NAMES,
  decodeProgramError,
  decodeTransactionError,
  isRegistryError,
  type DecodedTransactionError,
  type RegistryErrorCode,
  type RegistryErrorDetails,
} from './errors.js';
export {
  encodeRegistryMessage,
  decodeRegistryMessage,
  type RegistryMessageFields,
} from './message.js';
export {
  decodeCounter,
  decodeIdentity,
  decodeKeyAccount,
  decodePrecomputeHeader,
  decodeStage,
  type CounterAccount,
  type IdentityAccount,
  type KeyAccountRecord,
  type PrecomputeHeader,
  type PrecomputeStateName,
  type RawAccount,
  type StageAccount,
} from './layouts.js';
export {
  findCounterAddress,
  findIdentityAddress,
  findKeyAddress,
  findPrecomputeAddress,
  findStageAddress,
  keyDigest,
  type DerivedAddress,
} from './pda.js';
export * from './instructions.js';
export {
  DEVNET_GENESIS_HASH,
  LOCALNET_NETWORK_ID,
  MAINNET_GENESIS_HASH,
  TESTNET_GENESIS_HASH,
  assertEndpointAllowed,
  assertGenesis,
  assertSupportedCluster,
  decodeGenesisHash,
  networkIdFor,
  verifyProgram,
  type ProgramIdentity,
  type RegistryCluster,
} from './network.js';
export {
  backendAuthorizer,
  type AuthorizerBinding,
  type RegistryAuthorizer,
} from './authorizer.js';
export {
  fromKitRpc,
  RpcFailure,
  type Commitment,
  type RegistryRpc,
  type RpcAccount,
  type RpcAccountsSnapshot,
  type RpcBlockhash,
  type RpcSignatureStatus,
  type RpcSimulation,
  type RpcTransactionMeta,
} from './rpc.js';
export {
  DEFAULT_RETRY_POLICY,
  type RegistryEvent,
  type RetryPolicy,
  type Scheduler,
  type SendOptions,
  type SentTransaction,
} from './transactions.js';
export {
  planStaging,
  type StagingDecision,
  type StagingIntent,
  type StagingPlan,
} from './staging.js';
export {
  DERIVE_BOUNDARIES,
  nextEnrollmentStep,
  planPrecomputeStep,
  type EnrollmentSnapshot,
  type EnrollmentStep,
  type PrecomputeStepPlan,
} from './enrollment.js';
export { redactLogs, redactText } from './redact.js';
export {
  assessObservation,
  RegistryClient,
  type CostEstimate,
  type EnrollmentPlan,
  type EnrollmentResult,
  type OperationOutcome,
  type PendingOperation,
  type PostStateObservation,
  type PreparedAuthorization,
  type RegistryClientConfig,
} from './client.js';
