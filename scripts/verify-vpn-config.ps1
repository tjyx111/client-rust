param(
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$inputs = @(
    @{ Relative = 'vpn-config/ca/ca.pem'; Minimum = 1 },
    @{ Relative = 'vpn-config/sdk/sdk-identity.pem'; Minimum = 1 },
    @{ Relative = 'vpn-config/vpn-keys/udp32.bin'; Minimum = 32; Exact = 32 }
)

foreach ($input in $inputs) {
    $path = Join-Path $RepoRoot $input.Relative
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "missing_vpn_config_input=$($input.Relative)"
    }
    $length = (Get-Item -LiteralPath $path).Length
    if ($length -lt $input.Minimum -or ($input.ContainsKey('Exact') -and $length -ne $input.Exact)) {
        throw "invalid_vpn_config_input_length=$($input.Relative)"
    }
}

Write-Output 'vpn_config_preflight=ok source=vpn-config'
