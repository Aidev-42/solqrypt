# SolQrypt private developer preview (historical M6.3)

**Experimental; local test use only.** No public RPC, public deployment,
funding, real wallets or real-value custody. The historical packages used by this example were private and unpublished.
The original A9 exceptions remain unresolved. The Rev8 native Devnet Alpha
is historical; the corrected M6 source has not run on public Devnet.

This is a historical workflow, not a public preview installation guide.
For the current preview, see [Developer Quick Start](../../docs/developer-quickstart.md).

This example uses the previously verified M6.3 private test tarballs with
their exact detached consumer locks. The launcher creates new consumers
outside the checkout and installs only from the offline npm cache with
lifecycle scripts disabled. It uses separate disposable local validators
for the two explicitly selected backends.

## Run the private demo

From the reviewed M6.3 checkout, use the verified private bundle evidence directory (not its repository), a new output directory outside the repository, and the matching manifest SHA-256 and source tree. The shell variables below retain their P2 names; the final P4 bundle may be supplied instead, with its own matching manifest and tree. Use the
already installed pinned Agave v4.4.2 toolchain:

```bash
export AGAVE_BIN="$HOME/.local/agave/v4.4.2/solana-release/bin"
export npm_execpath="$(realpath "$(command -v npm)")"
bash scripts/run-developer-preview-local.sh "$P2_EVIDENCE" "$NEW_OUTPUT" "$P2_MANIFEST_SHA256" "$P2_TREE"
```

All four shell variables must be explicitly supplied; the launcher has no
public endpoint default. It checks the real local program bytes against the
previously accepted localnet ELF hash. It creates a separate temporary
ledger, deployer and program for each backend. Never point it at a live
validator or restore Alpha keys.

The installed examples are ordinary ESM scripts:

- `node crypto.mjs native` or `node crypto.mjs wasm` demonstrates ML-DSA-65
  signing and verification without RPC or module downloads.
- `registry.mjs` requires the launcher-supplied loopback URL, disposable
  program address, pinned local ELF hash, genesis hash and new output path.
  It creates two fresh in-memory classical signers and an opaque ML-DSA-65
  key, confirms enrollment and activation, creates a counter, confirms
  one relayed increment, revokes, and recovers eligible local rent.

The examples stop on unexpected or unresolved outcomes; they never
automatically re-sign or resubmit an ambiguous operation. They destroy
the ML-DSA key handle explicitly. The launcher stops its own validator
and removes its own temporary ledger and key files on normal or trapped
exit; it cannot guarantee cleanup after a crash or power loss.

Expected output includes the runtime identity, confirmed increment with
observed counter value 1, terminal revocation, and key/stage cleanup.
P3 passed this workflow on 2026-12-27 for both WASM-on-Node and Node-native, using separate fresh loopback validators and the verified P2 tarballs. M6.6 subsequently completed offline preview packaging acceptance; that acceptance does not establish compatibility of this historical launcher with the public preview.
The original SDK and Registry APIs, crypto code, package manifests and
SBF binaries are unchanged. This is not a security audit or production
release.
