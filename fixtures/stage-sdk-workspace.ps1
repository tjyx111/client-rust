param([Parameter(Mandatory)][string]$Workspace)
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
New-Item -ItemType Directory -Path $Workspace | Out-Null
foreach ($name in @('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'crates')) {
    Copy-Item -LiteralPath (Join-Path $repo $name) -Destination $Workspace -Recurse
}
$keys = New-Item -ItemType Directory -Path (Join-Path $Workspace 'vpn-config/vpn-keys')
New-Item -ItemType Directory -Path (Join-Path $Workspace 'vpn-config/ca'), (Join-Path $Workspace 'vpn-config/sdk') | Out-Null
$udpKey = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($udpKey) } finally { $rng.Dispose() }
[IO.File]::WriteAllBytes((Join-Path $keys.FullName 'udp32.bin'), $udpKey)
