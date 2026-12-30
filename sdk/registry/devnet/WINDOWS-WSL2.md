# Windows 11: Devnet tooling with PowerShell and WSL2

The Devnet build, the deployment and the Agave CLI run inside WSL2 (Ubuntu 24.04). PowerShell is
used to check and prepare WSL2. Keys are created inside WSL2, in the Linux home directory, where
POSIX permissions (700/600) are enforced. Do not keep keypairs under `C:\` or `/mnt/c`: NTFS
through WSL does not keep mode 600, and the tools refuse group- or world-readable key files.

## 1. Check prerequisites (PowerShell)

```powershell
cd C:\path\to\solqrypt
powershell -ExecutionPolicy Bypass -File sdk\registry\devnet\check-prereqs.ps1
```

If WSL or Ubuntu-24.04 is missing (administrator PowerShell, then reboot):

```powershell
wsl --install -d Ubuntu-24.04
wsl --set-default-version 2
```

## 2. Prepare Ubuntu-24.04 (inside WSL2)

```powershell
wsl -d Ubuntu-24.04
```

```bash
sudo apt-get update && sudo apt-get install -y build-essential git curl python3 xz-utils
# Node 22 (or 24): use your preferred installer, then check
node --version
# Agave v4.4.2 from the official release archive (verify its checksum before use)
#   https://github.com/anza-xyz/agave/releases/tag/v4.4.2
export PATH="$HOME/agave-v4.4.2/solana-release/bin:$PATH"
solana --version          # solana-cli 4.4.2 (src:1def29ed; …)
```

Clone the repository inside the Linux file system (not under `/mnt/c`), apply the reviewed
patch, then (keep every evidence output, such as `devnet-run/`, in the Linux file system too:
the flush and atomic-rename guarantees of the evidence files do not hold under `/mnt/c`, see
[`CRASH-SAFETY.md`](CRASH-SAFETY.md)):

```bash
cd ~/solqrypt
npm ci
npm run build:node && npm run build
bash experiments/sbf/registry-v3/build.sh
bash sdk/registry/devnet/check-prereqs.sh
```

## 3. Run the procedure

Follow [`README.md`](README.md) from step 1, inside the same WSL2 shell. The approval prompts
require an interactive terminal (Windows Terminal → Ubuntu-24.04 tab). Evidence directories can
live in the repository working tree or in your home directory; key directories must live under
`~/.config/solqrypt-devnet/`.

To read the public report from Windows:

```powershell
notepad \\wsl$\Ubuntu-24.04\home\<user>\solqrypt\devnet-run\DEVNET-EVIDENCE.md
```

## 4. Notes

- State-changing operations (deployment, acceptance) run only inside WSL2 with the repository,
  the keys and every evidence output on the WSL2 Linux file system. Native Windows and
  `/mnt/c` are not validated durable execution environments and are not used for them or for
  evidence storage (see the platform table in [`CRASH-SAFETY.md`](CRASH-SAFETY.md)).
- Native Windows was not exercised in the delivered validation (S1 on native Windows is
  BLOCKED there); running the client unit tests in PowerShell is possible but unvalidated.
  The delivered rehearsals ran on Linux, not inside a WSL2 host.
- `rehearse-local.sh` (about 30 minutes: the actual Devnet build with both backends, interrupted
  deployments, refusals and the localnet configuration) runs inside WSL2 with `AGAVE_BIN`
  pointing at the Agave `bin/` directory;
  it uses ports 8899 and 9900 on loopback (override with `RPC_PORT` / `FAUCET_PORT`).
- When done, delete the run's key directory inside WSL2:
  `rm -r ~/.config/solqrypt-devnet/<RUN>`.
