# M5.6 P5: prerequisite detection on Windows (PowerShell 5.1 or 7) - read-only.
#
#   powershell -ExecutionPolicy Bypass -File sdk\registry\devnet\check-prereqs.ps1
#
# The Devnet build, deployment and the Agave CLI run inside WSL2 (Ubuntu 24.04); the client
# tests can also run natively on Windows. This script checks both sides and makes no network
# request. Exit code 1 if anything required is missing.
$ErrorActionPreference = 'Continue'
$fails = 0
function Pass($m) { Write-Host "PASS $m" }
function Warn($m) { Write-Host "WARN $m" }
function Fail($m) { Write-Host "FAIL $m"; $script:fails++ }

Pass "PowerShell $($PSVersionTable.PSVersion)"
if ([Environment]::OSVersion.Platform -ne 'Win32NT') { Warn 'not running on Windows' }

$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if ($null -eq $wsl) {
    Fail 'WSL is not installed (wsl --install -d Ubuntu-24.04)'
} else {
    Pass 'wsl.exe present'
    $distros = (wsl.exe -l -q) -replace "`0", '' | Where-Object { $_ -ne '' }
    if ($distros -contains 'Ubuntu-24.04') { Pass 'WSL distribution Ubuntu-24.04' }
    else { Fail "Ubuntu-24.04 not installed (found: $($distros -join ', '))" }
    $status = (wsl.exe --status) -replace "`0", ''
    if ($status -match 'Default Version:\s*2' -or $status -match 'version:\s*2') { Pass 'WSL 2 default' }
    else { Warn 'could not confirm WSL 2 as the default version (wsl --set-default-version 2)' }
}

foreach ($tool in @('git', 'node', 'npm')) {
    $cmd = Get-Command $tool -ErrorAction SilentlyContinue
    if ($null -eq $cmd) { Fail "$tool missing on Windows" } else { Pass "$tool $((& $tool --version) | Select-Object -First 1)" }
}
$node = Get-Command node -ErrorAction SilentlyContinue
if ($null -ne $node) {
    $major = [int](((node --version) -replace '^v', '').Split('.')[0])
    if ($major -lt 22) { Fail "node $(node --version): need ^22.13, ^24 or >=26" }
}

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
if (Test-Path (Join-Path $repo 'node_modules')) { Pass 'npm ci done (Windows checkout)' } else { Warn 'npm ci not run in the Windows checkout' }

if ($null -ne $wsl) {
    $agave = (wsl.exe -d Ubuntu-24.04 -- bash -lc 'command -v solana >/dev/null && solana --version || echo missing') -replace "`0", ''
    if ($agave -match 'solana-cli 4\.4\.2 \(src:1def29ed') { Pass "WSL2: $agave" }
    elseif ($agave -match 'missing') { Fail 'WSL2: Agave CLI missing (install v4.4.2 inside Ubuntu-24.04)' }
    else { Warn "WSL2: $agave (validated: 4.4.2 src:1def29ed)" }
    $wslNode = (wsl.exe -d Ubuntu-24.04 -- bash -lc 'command -v node >/dev/null && node --version || echo missing') -replace "`0", ''
    if ($wslNode -match 'missing') { Fail 'WSL2: node missing' } else { Pass "WSL2: node $wslNode" }
}

Write-Host ''
Write-Host 'Run the full Linux-side check inside WSL2: bash sdk/registry/devnet/check-prereqs.sh [KEYS_DIR]'
if ($fails -eq 0) { Write-Host 'All Windows-side prerequisites met.'; exit 0 }
Write-Host "$fails prerequisite(s) missing."
exit 1
