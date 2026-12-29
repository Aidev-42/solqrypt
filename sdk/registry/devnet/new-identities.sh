#!/usr/bin/env bash
# M5.6 P5: create the disposable Devnet keypairs — on the owner's machine only.
#
#   bash sdk/registry/devnet/new-identities.sh [RUN_ID]
#
# Creates $SOLQRYPT_DEVNET_KEYS/<RUN_ID>/ (default ~/.config/solqrypt-devnet/<UTC timestamp>/,
# mode 700) with one keypair per role, each mode 600:
#   deployer            fee payer of the deployment
#   upgrade-authority   upgrade authority of the program (no SOL needed)
#   program-id          the program address (no SOL needed)
#   buffer              deployment buffer (supplied to the CLI so that it never generates one)
#   owner-a, owner-b    registry identity owners (scenario)
#   relayer             submits authorized operations (scenario)
# Keys are created without a BIP-39 passphrase and without printing any recovery phrase; the
# CLI's output is discarded. Only public addresses are printed and written to
# public-addresses.json. Nothing leaves the machine; nothing is funded.
#
# These keys are for Devnet only: never fund them with real SOL and never reuse them.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
base="${SOLQRYPT_DEVNET_KEYS:-$HOME/.config/solqrypt-devnet}"
run="${1:-$(date -u +%Y%m%dT%H%M%SZ)}"
[[ $run =~ ^[A-Za-z0-9._-]+$ ]] || { echo "invalid run id" >&2; exit 2; }
dir="$base/$run"
command -v solana-keygen >/dev/null || { echo "solana-keygen not on PATH (install Agave v4.4.2)" >&2; exit 1; }
mkdir -p "$base"
case "$(cd "$base" && pwd)" in "$root"*) echo "the key directory must be outside the repository" >&2; exit 1 ;; esac
[[ ! -e $dir ]] || { echo "$dir exists; choose a new run id" >&2; exit 1; }
umask 077
mkdir -m 700 "$dir"
roles=(deployer upgrade-authority program-id buffer owner-a relayer owner-b)
for role in "${roles[@]}"; do
    # Output discarded: solana-keygen prints the recovery phrase unless silenced.
    solana-keygen new --no-bip39-passphrase --silent --outfile "$dir/$role.json" >/dev/null 2>&1
    chmod 600 "$dir/$role.json"
done
{
    echo "{"
    for i in "${!roles[@]}"; do
        sep=","
        [[ $i == $((${#roles[@]} - 1)) ]] && sep=""
        echo "  \"${roles[$i]}\": \"$(solana-keygen pubkey "$dir/${roles[$i]}.json")\"$sep"
    done
    echo "}"
} > "$dir/public-addresses.json"
chmod 644 "$dir/public-addresses.json"
echo "Disposable Devnet keypairs created in $dir (mode 700; files 600):"
cat "$dir/public-addresses.json"
cat <<EOF

Next (no funds have been moved):
  1. Run the preflight with these public addresses to get the exact SOL each role needs:
     node sdk/registry/devnet/preflight.ts --purpose deploy --url https://api.devnet.solana.com \\
       --program-id $(solana-keygen pubkey "$dir/program-id.json") \\
       --deployer $(solana-keygen pubkey "$dir/deployer.json") \\
       --owner-a $(solana-keygen pubkey "$dir/owner-a.json") \\
       --relayer $(solana-keygen pubkey "$dir/relayer.json") \\
       --owner-b $(solana-keygen pubkey "$dir/owner-b.json") --out preflight.json
  2. Obtain Devnet SOL yourself (faucet.solana.com) for deployer, owner-a, relayer, owner-b.
  3. Back up nothing to the repository; delete $dir when the review is complete.
EOF
