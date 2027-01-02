# Developer Quick Start

**Experimental private Preview 2 preparation. HOLD PUBLICATION / HOLD DEVNET.**

Version `0.1.0-preview.1` is the earlier public preview. M8.9 accepted the private
Linux and Windows developer kit with ML-DSA-44. Version `0.1.0-preview.2` is a
private source candidate pending fresh builds and acceptance. Its npm release
requires separate authorization.

Nothing here authorizes public network activity, public deployment
or the use of real assets.

## 1. Choose a runtime

The SDK and Registry are ESM-only packages. Select a backend explicitly.
Native loading never silently switches to WebAssembly.

| Runtime         | Package requirements                         |
| --------------- | -------------------------------------------- |
| WASM on Node.js | SDK with its bundled WebAssembly module      |
| Node-native     | SDK and the matching native platform package |
| Registry        | Registry, SDK and the selected runtime       |

The validated native preview targets are Linux x64 glibc and Windows x64.
Other native targets are unsupported. See [Runtimes](runtimes.md).

## 2. Obtain the preview packages

Use the verified offline preview artifacts and their matching dependency
locks until public publication is separately authorized.

The public packaging workflow is documented in
[Public Preview Packaging](public-preview-packaging.md).

After authorized npm publication, the intended package versions are:

- `@solqrypt/sdk@0.1.0-preview.2`
- `@solqrypt/registry@0.1.0-preview.2`

The public SDK archive declares exactly pinned optional dependencies
for its two native platform packages. Omitting optional dependencies
provides a WASM-only installation.

Do not attempt public registry installation before publication.
Do not mix versions, local and release integrity manifests, or workspace
links with detached consumer installations.

The following examples assume the matching verified packages have
already been installed.

## 3. Sign and verify offline

Create an ESM file in the installed consumer, outside the source checkout.
This example uses only installed WASM files and OS-backed randomness; there
is no remote RPC or module fetch.

```js
import { readFile } from 'node:fs/promises';
import { loadWasmBackend } from '@solqrypt/sdk/wasm';
import * as glue from '@solqrypt/sdk/wasm/glue';

const wasm = await readFile(new URL(import.meta.resolve('@solqrypt/sdk/wasm/module')));
const backend = await loadWasmBackend({ glue, wasm });
if (backend.runtime !== 'wasm') throw new Error('Unexpected runtime');

const scheme = await backend.signatureScheme('ML-DSA-65');
const keyPair = await scheme.generateKeyPair();
try {
  const message = new TextEncoder().encode('SolQrypt developer preview');
  const signature = await scheme.sign(keyPair.privateKey, message);
  await scheme.verify(keyPair.publicKey, message, signature);
  console.log(backend.runtime, 'verified');
} finally {
  keyPair.privateKey.destroy();
}
```

For the native version, replace the imports and backend initialization up to
the runtime assertion with:

```js
import { loadNodeBackend } from '@solqrypt/sdk/node';

const backend = await loadNodeBackend();
if (backend.runtime !== 'node-native') throw new Error('Unexpected runtime');
```

Keep the scheme, key generation, verification and cleanup code unchanged.
Run the resulting file with Node.js. The expected output is the selected
runtime and `verified`. P3 independently executed the installed-package crypto example for each backend: a 1,952-byte public key, a 3,309-byte signature, successful verification, and rejection of the changed message. The short snippet here illustrates the same API. No private-key bytes are exported. Verification rejects
rather than returning a boolean. Explicitly destroy opaque handles and KEM
shared secrets when finished; see [Runtimes](runtimes.md#handles-and-shared-secrets).
Do not rely on complete physical erasure.

## 4. Try the registry only on a disposable local validator

The detached Registry example and launcher passed in M6.3 P3 using two freshly started loopback validators (one per runtime). The [historical installed examples README](../examples/developer-preview/README.md) records that M6.3 workflow and requires its matching historical source and artifacts. It is not a validated launcher for the public preview. See also the [Registry README](../sdk/registry/README.md). The older M5.6 P4 integration example remains repository-internal.

The launcher requires:

- An explicit loopback RPC endpoint and the `localnet` profile.
- A fresh temporary validator ledger and disposable local program.
- An independently pinned local ELF SHA-256 and matching deployed ProgramData.
- Fresh synthetic local-only identities and test funding from that validator only.
- An explicitly chosen native or WASM backend.

The verified P3 flow estimated enrollment cost, enrolled and confirmed activation, created a counter, confirmed an increment and observed value 1, revoked and recovered eligible rent in both runtimes. The example must stop on unexpected outcomes. A
read-only resolution can check an ambiguous receipt without signing or sending
again; never continue the write flow on unresolved or unexpected outcomes.

Cleanup includes destruction of the ML-DSA handle and termination of the
disposable validator, with only non-secret evidence retained. Do not read
existing wallet files, restore Alpha keys, use a public faucet or send to a
public endpoint. Follow the [Registry API guide](registry-api.md) for outcome
semantics.

## 5. Understand the limits

The Rev8 native Devnet Alpha is a closed historical result. M6.1 and M6.2
have limited local acceptance; the corrected M6 source has not run on
public Devnet. Original A9 exceptions remain unresolved. M6.6 accepted offline preview packaging and local integration. It does not authorize public publication or a new Devnet run.

SolQrypt provides experimental application-level authorization, not
quantum-resistant Solana wallets, accounts, transaction authorization or
consensus. It is not independently security-audited, formally verified or
FIPS certified. Do not entrust real-value custody to this preview.
