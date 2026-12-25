param([ValidateSet('baseline','restart')][string]$Mode, [switch]$ConfirmDriverTest, [switch]$Svx1, [switch]$StableChacha)
$ErrorActionPreference = 'Stop'
if (!$ConfirmDriverTest -or !$Mode) { throw 'Specify the experiment and confirm the demo driver test.' }
if ($StableChacha -and $Svx1) { throw 'Choose one encryption mode' }
$remote = 'root@192.168.56.103'
$sshOptions = '-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5'
$dir = Join-Path (Resolve-Path target) ('udp-restart-' + $Mode + '-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory $dir)
$probe = Join-Path $dir 'restart-probe.exe'
$go = Join-Path $dir 'go'
$remoteDir = '/tmp/svpn-sdk-restart-' + [guid]::NewGuid().ToString('N')
$remoteCreated = $false
$app = $null
$server = $null
$sdk = $null
$stableState = Join-Path $dir 'stable-uplink.state'
function Start-PipeProcess($file, $arguments) {
    $info = [Diagnostics.ProcessStartInfo]::new($file, $arguments)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    return [Diagnostics.Process]::Start($info)
}
try {
    $sdkPath = (Resolve-Path target/release/simple-vpn-client.exe).Path
    "sdk_sha256=$((Get-FileHash $sdkPath).Hash) mode=$Mode"
    Add-Type -Path (Resolve-Path fixtures/native-udp-restart.cs) -OutputAssembly $probe -OutputType ConsoleApplication
    ssh -o BatchMode=yes -o StrictHostKeyChecking=yes $remote "mkdir -m 700 $remoteDir"
    if ($LASTEXITCODE) { throw 'Remote fixture directory' }
    $remoteCreated = $true
    scp -q -o BatchMode=yes -o StrictHostKeyChecking=yes fixtures/encrypted-udp-linux-bridge.py "${remote}:$remoteDir/bridge.py"
    if ($LASTEXITCODE) { throw 'Bridge upload' }
    scp -q -o BatchMode=yes -o StrictHostKeyChecking=yes fixtures/direct-udp-linux.py fixtures/native_udp_restart.py "${remote}:$remoteDir/"
    if ($LASTEXITCODE) { throw 'Fixture upload' }
    $repo = '/root/lbs/private/simple-vpn'
    $linuxMode = if ($StableChacha) { "stable-chacha-$Mode" } elseif ($Svx1) { "svx1-$Mode" } else { $Mode }
    $server = Start-PipeProcess ssh.exe "$sshOptions $remote cd $repo && python3 -B $remoteDir/direct-udp-linux.py $remoteDir/bridge.py $repo/target/release/simple-vpn $linuxMode"
    $serverErr = $server.StandardError.ReadToEndAsync()
    $record = [byte[]]::new($(if ($StableChacha) { 92 } else { 76 }))
    try {
        $offset = 0
        while ($offset -lt $record.Length) {
            $read = $server.StandardOutput.BaseStream.ReadAsync($record,$offset,$record.Length-$offset)
            if (!$read.Wait(6000) -or $read.Result -eq 0) { throw 'No signing record' }
            $offset += $read.Result
        }
        "signing_bytes=76 delivery_bytes=$offset"
        $appArgs = '"{0}"' -f $go
        if ($StableChacha) { $appArgs += ' 600 20' }
        $app = Start-PipeProcess $probe $appArgs
        $appOut = $app.StandardOutput.ReadToEndAsync()
        $appErr = $app.StandardError.ReadToEndAsync()
        $manifest = Get-Content fixtures/design-freeze/netfilter-abi-x64.json -Raw | ConvertFrom-Json
        $cfg = Join-Path $dir 'session.json'
        $sessionConfig = @{
            version=1; pid=$app.Id; target='192.168.56.103:29472'; peer='192.168.56.103:31000'
            binding='01020304123400650afa0002'
            policy=@{version=1; scope=@{game_id='restart-echo'; platform=3; game_area=0; proxy_mode='process'}
                owned_processes=@('restart-probe.exe'); dns_default='direct'
                rules=@(@{id='echo'; priority=0; match=@{protocols=@('UDP'); ports=@('29472')}; action='proxy'})}
        }
        if ($Svx1) {
            $sessionConfig.mode = 'svx1'
            $sessionConfig.inner_mtu = 1400
        }
        if ($StableChacha) {
            # Linux initialized fresh keys. Windows owns this test session's uplink allocation.
            $sha = [Security.Cryptography.SHA256CryptoServiceProvider]::new()
            try {
                $fingerprint = $sha.ComputeHash($record,12,32)
            } finally { $sha.Dispose() }
            $state = [IO.File]::Open($stableState,'CreateNew','Write','None')
            try {
                $header = [Text.Encoding]::ASCII.GetBytes('STSEQ002')
                $state.Write($header,0,$header.Length)
                $state.Write($fingerprint,0,$fingerprint.Length)
                $state.Write($record,76,16)
                $state.Flush($true)
            } finally { $state.Dispose() }
            $sessionConfig.mode = 'stable-chacha'
            $sessionConfig.stable_sequence_state = $stableState
        }
        $sessionConfig | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $cfg -Encoding ascii
        $sdk = Start-PipeProcess $sdkPath ('"{0}" "{1}" "{2}"' -f $manifest.artifacts[0].path,$manifest.artifacts[1].path,$cfg)
        $sdkErr = $sdk.StandardError.ReadToEndAsync()
        "sdk_pid=$($sdk.Id) application_pid=$($app.Id)"
        $sdk.StandardInput.BaseStream.Write($record,0,76)
        $sdk.StandardInput.BaseStream.Flush()
        if ($Svx1 -or $StableChacha) { $sdk.StandardInput.Close() }
    } finally { [Array]::Clear($record,0,$record.Length) }
    $ready = $false
    for ($index=0; $index -lt 40; $index++) {
        $line = $sdk.StandardOutput.ReadLineAsync()
        if (!$line.Wait(12000) -or $null -eq $line.Result) { break }
        $line.Result
        if ($line.Result -eq 'native_udp_ready=1') { $ready=$true; break }
    }
    if (!$ready) { throw 'SDK readiness' }
    $sdkOut = $sdk.StandardOutput.ReadToEndAsync()
    [void](New-Item -ItemType File $go)
    if (!$app.WaitForExit(20000)) { throw 'Probe timeout' }
    $appOut.Result
    $appErr.Result
    "probe_exit=$($app.ExitCode)"
    $server.StandardInput.BaseStream.WriteByte(68)
    $server.StandardInput.BaseStream.Flush()
    if (!$sdk.WaitForExit(8000)) { throw 'SDK exit timeout' }
    $sdkOut.Result
    "sdk_exit=$($sdk.ExitCode)"
    if (!$server.WaitForExit(12000)) { throw 'Linux fixture exit timeout' }
    "fixture_exit=$($server.ExitCode)"
    if ($server.ExitCode -or $app.ExitCode -or $sdk.ExitCode) { throw 'Experiment fixture failed' }
} finally {
    if ($app -and !$app.HasExited) { $app.Kill(); [void]$app.WaitForExit(3000) }
    if ($sdk) {
        [void]$sdk.WaitForExit(5000)
        if ($sdkErr.IsCompleted) { $sdkErr.Result }
    }
    if ($server) {
        $server.StandardInput.Close()
        [void]$server.WaitForExit(9000)
        if ($serverErr.IsCompleted) { $serverErr.Result }
    }
    if ($remoteCreated -and (!$server -or $server.HasExited)) {
        ssh -o BatchMode=yes -o StrictHostKeyChecking=yes $remote "rm -f -- $remoteDir/bridge.py $remoteDir/direct-udp-linux.py $remoteDir/native_udp_restart.py && rmdir -- $remoteDir"
        "remote_cleanup_exit=$LASTEXITCODE"
    }
    if (Test-Path -LiteralPath $go) { Remove-Item -LiteralPath $go }
    if ($StableChacha -and (Test-Path -LiteralPath $stableState) -and (!$sdk -or $sdk.HasExited)) {
        Remove-Item -LiteralPath $stableState
    }
}
