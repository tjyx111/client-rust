param(
    [ValidateSet('direct','proxy','bare')][string]$Mode,
    [ValidateRange(1,3)][int]$Rounds = 3,
    [ValidateRange(1,64)][int]$Window = 16,
    [Parameter(Mandatory=$true)][string]$RemoteDir,
    [string]$SdkExe = 'target/release/simple-vpn-client.exe',
    [switch]$ConfirmDriverTest
)
$ErrorActionPreference = 'Stop'
if (!$ConfirmDriverTest -or !$Mode -or $RemoteDir -cnotmatch '^/tmp/svpn-[a-zA-Z0-9-]+$') {
    throw 'Specify the mode, scoped remote directory, and driver test confirmation.'
}
$dir = New-Item -ItemType Directory (Join-Path (Resolve-Path target) ("udp-200mb-$Mode-$Window-" + [Guid]::NewGuid().ToString('N')))
$gate = Join-Path $dir.FullName 'go'
$appLog = Join-Path $dir.FullName 'application.log'
$source = (Resolve-Path fixtures/native-udp-download.cs).Path
$sourceHash = (Get-FileHash $source).Hash
$probeDirectory = Join-Path (Resolve-Path target) "udp-download-probe-$sourceHash"
[void](New-Item -ItemType Directory -Force $probeDirectory)
$probe = Join-Path $probeDirectory 'udp-download-path.exe'
if (!(Test-Path -LiteralPath $probe)) {
    Add-Type -Path $source -OutputAssembly $probe -OutputType ConsoleApplication
}
$testedExe = (Resolve-Path -LiteralPath $SdkExe).Path
$ssh = '-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5 root@192.168.56.103'
$server = $null
$app = $null
$sdk = $null
$completed = $false
Write-Output "mode=$Mode window=$Window rounds=$Rounds evidence=$($dir.FullName)"
Write-Output "sdk_sha256=$((Get-FileHash $testedExe).Hash)"
Write-Output "application_sha256=$((Get-FileHash $probe).Hash)"
try {
    if ($Mode -eq 'proxy') {
        $launch = "$ssh cd /root/lbs/private/simple-vpn && python3 -B $RemoteDir/direct-udp-linux.py $RemoteDir/bridge.py /root/lbs/private/simple-vpn/target/release/simple-vpn download $Rounds"
        $info = [Diagnostics.ProcessStartInfo]::new('ssh.exe', $launch)
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $server = [Diagnostics.Process]::Start($info)
        $serverError = $server.StandardError.ReadToEndAsync()
        $record = [byte[]]::new(76)
        $offset = 0
        $clock = [Diagnostics.Stopwatch]::StartNew()
        while ($offset -lt $record.Length) {
            $remaining = 12000 - [int]$clock.ElapsedMilliseconds
            if ($remaining -le 0) {throw 'Signing record timeout'}
            $read = $server.StandardOutput.BaseStream.ReadAsync($record,$offset,$record.Length - $offset)
            if (!$read.Wait($remaining) -or $read.Result -eq 0) {throw 'Signing record unavailable'}
            $offset += $read.Result
        }
        Write-Output "signing_record_bytes=$offset elapsed_ms=$($clock.ElapsedMilliseconds)"
    } else {
        $info = [Diagnostics.ProcessStartInfo]::new('ssh.exe', "$ssh timeout 680s python3 -B $RemoteDir/native-udp-download.py direct $Rounds")
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $server = [Diagnostics.Process]::Start($info)
        $serverError = $server.StandardError.ReadToEndAsync()
        $ready = $server.StandardOutput.ReadLineAsync()
        if (!$ready.Wait(12000) -or $ready.Result -ne 'ready') {throw 'Direct fixture did not bind'}
        $serverOutput = $server.StandardOutput.ReadToEndAsync()
        if ($Mode -eq 'direct') {
            # DIRECT needs a syntactically valid record at startup but never uses its tunnel.
            $record = [byte[]]::new(76)
            [byte[]]$binding = 1,2,3,4,18,52,0,101,10,250,0,2
            [Array]::Copy($binding,$record,12)
            for ($index=12; $index -lt 76; $index++) {$record[$index] = 1 + [int]($index -ge 44)}
        }
    }

    $appArgs = '"{0}" "{1}" {2} {3}' -f $gate,(Join-Path $dir.FullName 'file'),$Window,$Rounds
    $app = Start-Process $probe -ArgumentList $appArgs -RedirectStandardOutput $appLog -RedirectStandardError (Join-Path $dir.FullName 'application.err') -WindowStyle Hidden -PassThru
    $null = $app.Handle
    Write-Output "application_pid=$($app.Id)"
    if ($Mode -ne 'bare') {
        $manifest = Get-Content fixtures/design-freeze/netfilter-abi-x64.json -Raw | ConvertFrom-Json
        $config = @{
            version=1; pid=$app.Id; target='192.168.56.103:29472'; peer='192.168.56.103:31000'
            binding='01020304123400650afa0002'
            policy=@{
                version=1; scope=@{game_id='udp-benchmark'; platform=3; game_area=0; proxy_mode='process'}
                owned_processes=@([IO.Path]::GetFileName($probe)); dns_default='direct'
                rules=@(@{id='download'; priority=0; match=@{protocols=@('UDP'); ports=@('29472')}; action=$Mode})
            }
        }
        $configPath = Join-Path $dir.FullName 'session.json'
        $config | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $configPath -Encoding ascii
        $arguments = '"{0}" "{1}" "{2}"' -f $manifest.artifacts[0].path,$manifest.artifacts[1].path,$configPath
        $info = [Diagnostics.ProcessStartInfo]::new($testedExe,$arguments)
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $sdk = [Diagnostics.Process]::Start($info)
        $null = $sdk.Handle
        $sdkError = $sdk.StandardError.ReadToEndAsync()
        try {
            $sdk.StandardInput.BaseStream.Write($record,0,76)
            $sdk.StandardInput.BaseStream.Flush()
        } finally {[Array]::Clear($record,0,$record.Length)}
        $clock = [Diagnostics.Stopwatch]::StartNew()
        do {
            $remaining = 15000 - [int]$clock.ElapsedMilliseconds
            if ($remaining -le 0) {throw 'SDK readiness timeout'}
            $line = $sdk.StandardOutput.ReadLineAsync()
            if (!$line.Wait($remaining) -or $null -eq $line.Result) {throw 'SDK did not report readiness'}
            Write-Output $line.Result
        } until ($line.Result -eq 'native_udp_ready=1')
        $sdkOutput = $sdk.StandardOutput.ReadToEndAsync()
    }
    New-Item -ItemType File $gate | Out-Null
    if (!$app.WaitForExit(650000) -or $app.ExitCode -ne 0) {throw 'Download client did not complete'}
    Get-Content -LiteralPath $appLog
    Write-Output "application_cpu_seconds=$($app.TotalProcessorTime.TotalSeconds)"
    if ($Mode -eq 'proxy') {
        $server.StandardInput.BaseStream.WriteByte(68)
        $server.StandardInput.BaseStream.Flush()
    }
    if ($sdk) {
        if (!$sdk.WaitForExit(8000)) {throw 'SDK shutdown timeout'}
        $shutdown = $sdkOutput.GetAwaiter().GetResult()
        Write-Output $shutdown
        Write-Output "sdk_cpu_seconds=$($sdk.TotalProcessorTime.TotalSeconds)"
        if ($sdk.ExitCode -ne 0 -or $shutdown -notmatch 'native_udp_module_released=1') {throw 'SDK shutdown failed'}
        $result = [regex]::Match($shutdown,'created=1 closed=1 post_accepted=([0-9]+) rejected=([0-9]+) workers_after_free=0')
        $minimum = $Rounds * 200000
        if ($Mode -eq 'direct') {$minimum *= 2}
        if (!$result.Success -or [int]$result.Groups[1].Value -lt $minimum) {throw 'Incomplete NFAPI posts'}
    }
    if (!$server.WaitForExit(12000) -or $server.ExitCode -ne 0) {throw 'Linux fixture shutdown failed'}
    $linux = $serverError.GetAwaiter().GetResult()
    if ($Mode -ne 'proxy') {$linux += $serverOutput.GetAwaiter().GetResult()}
    Write-Output $linux
    if ($Mode -eq 'proxy' -and ($linux -notmatch 'host_only_up Sent' -or $linux -notmatch 'host_only_down Sent' -or $linux -notmatch 'stage=tun_cleanup')) {
        throw 'Missing Linux tunnel path evidence'
    }
    if ([regex]::Matches($linux,'unique=200000').Count -ne $Rounds) {throw 'Incomplete Linux chunk coverage'}
    $completed = $true
} finally {
    if (!$completed) {
        if (Test-Path -LiteralPath $appLog) {Get-Content -LiteralPath $appLog -Tail 12}
        if (Test-Path -LiteralPath (Join-Path $dir.FullName 'application.err')) {Get-Content -LiteralPath (Join-Path $dir.FullName 'application.err')}
    }
    if ($app -and !$app.HasExited) {$app.Kill(); [void]$app.WaitForExit(3000)}
    if ($sdk) {
        [void]$sdk.WaitForExit(6000)
        if ($sdkError.IsCompleted) {Write-Output $sdkError.Result}
    }
    if ($server) {
        if ($Mode -eq 'proxy') {$server.StandardInput.Close()}
        if (!$server.WaitForExit(5000)) {$server.Kill(); [void]$server.WaitForExit(2000)}
        if (!$completed -and $serverError.IsCompleted) {Write-Output $serverError.Result}
    }
    for ($round=1; $round -le $Rounds; $round++) {
        $file = Join-Path $dir.FullName "file-$round.bin"
        if (Test-Path -LiteralPath $file) {Remove-Item -LiteralPath $file}
    }
    if (Test-Path -LiteralPath $gate) {Remove-Item -LiteralPath $gate}
}
