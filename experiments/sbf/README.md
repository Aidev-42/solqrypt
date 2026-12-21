# Local Solana staging experiment

This SBF program only receives signature fragments. It cannot authorize an
increment or transfer assets. Run it in LiteSVM with synthetic accounts only.
There is no network deployment, validator RPC, initialization or upgrade path.

## Reproduce

Use x86-64 Linux, Node 24, Python 3.11+ in an isolated environment, GNU sed,
curl and the built SDK and WASM artifacts from the [offline demo](../rattle/README.md).
Extract [Anza platform-tools v1.59](https://github.com/anza-xyz/platform-tools/releases/download/v1.59/platform-tools-linux-x86_64.tar.bz2)
after verifying the archive SHA-256
`638ec41a63206a612885bfa8622c75f175f02a39d18f37e765b77b19f3bd7e0a`.
Set PLATFORM_TOOLS to the absolute directory containing rust/ and llvm/.
From the repository root run

```bash
python -m pip install solders==0.29.0
bash experiments/sbf/build.sh
node experiments/sbf/demo.mjs
```

The build pins Pinocchio 0.8.4 by digest. It removes the obsolete no_mangle
attribute on the dependency's panic handler in a temporary directory for the
bundled rustc 1.95 compiler. No SDK dependencies or workspace toolchains change.

## Trust boundary

The harness injects program-owned accounts, including a 1952-byte registered
key and an 8-byte counter. The stage account contains SQ01, the authorized
signer, counter and key addresses (32 bytes each), nonce and expiry (u64),
bytes written (u16), and 3309 bytes of storage. All integers are little endian.
An upload targets these addresses, the current counter and the inclusive expiry.
The signer is authenticated by the runtime. The program shares fragment_size
with the [Rattle receiver](../rattle/receiver.rs). It seals by reaching 3309
bytes and rejects all subsequent writes. The counter stays unchanged.

In the local run at slot 100, the four legacy transactions consumed the following
compute units, including program entry and account checks.

| Wire bytes | Signature bytes | CU  |
| ---------- | --------------- | --- |
| 1232       | 943             | 435 |
| 1232       | 943             | 436 |
| 1232       | 943             | 436 |
| 769        | 480             | 433 |

Total staging cost was 1740 CU across four transactions. These are fixture
measurements, not a network estimate. Eight negative cases check state after
rejection, including slot 101 and a replay with a fresh blockhash. A second
run stages a modified signature successfully. The host WASM verifier rejects
it. This demonstrates why completion alone must never authorize a change.

The VM does not verify ML-DSA. The measurements exclude that verification,
account provisioning and cleanup. Production use would also require trusted
registration, cluster binding, immutable account relationships, atomic
verification and consumption, a rent recovery policy and an authority model.
