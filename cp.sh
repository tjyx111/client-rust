#!/usr/bin/env bash
set -eu

cd -- "$(dirname -- "$0")"
target=x86_64-pc-windows-msvc
cargo build --locked --release --package simple-vpn-client --bins --target "$target" --target-dir target

release_dir=/c/Users/admin/Desktop/rustclient
build_dir="target/$target/release"
# Matching x64 C API and WFP driver for local development.
wfp=../client-cpp/nfsdk-demo-1.7.6.4/nfsdk/wfp/bin
mkdir -p -- "$release_dir"
cp -- "$build_dir/sdk-client.exe" "$build_dir/simple-vpn-client.exe" \
    "$wfp/release_c_api/x64/nfapi.dll" "$wfp/driver/x64/netfilter2.sys" "$release_dir/"

export SDK_PACKAGE_DIR
SDK_PACKAGE_DIR=$(cygpath -aw "$release_dir")
powershell.exe -NoProfile -NonInteractive -Command '
    $ErrorActionPreference = "Stop"
    $dir = $env:SDK_PACKAGE_DIR
    $configPath = Join-Path $dir "sdk-client.json"
    if (!(Test-Path -LiteralPath $configPath)) {
        $config = [ordered]@{
            control_plane = ""
            dns_upstream = "8.8.8.8:53"
        }
        $json = $config | ConvertTo-Json
        [IO.File]::WriteAllText($configPath, $json)
    } else {
        $config = Get-Content -LiteralPath $configPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $changed = $false
        foreach ($entry in @{nfapi_dll="nfapi.dll"; driver_sys="netfilter2.sys"}.GetEnumerator()) {
            if ($config.($entry.Key) -eq (Join-Path $dir $entry.Value)) {
                $config.PSObject.Properties.Remove($entry.Key)
                $changed = $true
            }
        }
        if ($changed) {
            $temporary = Join-Path $dir ([IO.Path]::GetRandomFileName())
            try {
                [IO.File]::WriteAllText($temporary, ($config | ConvertTo-Json -Depth 100))
                [IO.File]::Replace($temporary, $configPath, [NullString]::Value)
            } finally {
                if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
            }
        }
    }
    $shortcutPath = Join-Path ([Environment]::GetFolderPath("DesktopDirectory")) "sdk-client.lnk"
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcutPath)
    $shortcut.TargetPath = Join-Path $dir "sdk-client.exe"
    $shortcut.WorkingDirectory = $dir
    $shortcut.Save()
'
printf 'Local client package: %s\n' "$SDK_PACKAGE_DIR"
