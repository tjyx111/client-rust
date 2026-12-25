param([Parameter(Mandatory=$true)][string]$RunDir)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../restart-capture-io.ps1')
. (Join-Path $PSScriptRoot '../reauth-timeout-capture.ps1')
$path = Join-Path (Resolve-Path -LiteralPath $RunDir).Path 'reauth-test.jsonl'
$writer = Open-RestartEvidence $path
$sdk = $null
try {
    $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'powershell.exe'))
    $info.Arguments = '-NoProfile -Command "[Console]::Error.WriteLine(''ignored vpn-v02-reauth-timeout''); [Console]::In.ReadLine() | Out-Null; [Console]::Error.WriteLine(''vpn-v02-reauth-timeout''); [Console]::In.ReadLine() | Out-Null; [Console]::Error.WriteLine(([ordered]@{event=''sdk_gui_closed'';gui=@{close=@{state=''ready''}}} | ConvertTo-Json -Depth 4 -Compress))"'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardError = $true
    $captureClock = [Diagnostics.Stopwatch]::StartNew()
    $sdk = [Diagnostics.Process]::Start($info)
    $stderrCapture = [ReauthTimeoutCapture]::new()
    $err = $stderrCapture.ReadAsync($sdk.StandardError, $captureClock)
    $script:timeoutRecorded = $false
    $script:samples = 0
    function Note($stage,$data) {
        Write-RestartEvidence $writer (@{stage=$stage;data=$data} | ConvertTo-Json -Depth 16 -Compress)
    }
    function Read-State {
        $script:samples++
        $state = 'ready'
        if ($script:samples -eq 2) { $sdk.StandardInput.WriteLine('trigger') }
        if ($stderrCapture.Timeout) { $state = 'failed' }
        if ($script:samples -gt 20) { throw 'fake_timeout_missing' }
        @{sampled_at_unix_ms=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds();state=@{driver=$state;worker=$state;session=$state}}
    }
    Wait-ReauthTimeout
    if ($sdk.HasExited -or !$script:timeoutRecorded) { throw 'live_stderr_capture_failed' }
    $forced = Stop-RestartGui $sdk { $sdk.StandardInput.WriteLine('close') }
    if ($forced -or $sdk.ExitCode -ne 0 -or !$err.Wait(3000) -or !$stderrCapture.Closed) { throw 'fake_gui_cleanup_failed' }
    if ($stderrCapture.Closed.ElapsedMs -lt $stderrCapture.Timeout.ElapsedMs) { throw 'stderr_clock_order_invalid' }
    Write-ReauthGuiClosed
    $pidExpected = $sdk.Id
} finally {
    try {
        if ($sdk) {
            try { if (!$sdk.HasExited) { $null = Stop-RestartGui $sdk { $sdk.StandardInput.Close() } } }
            finally { $sdk.Dispose() }
        }
    } finally { $writer.Dispose() }
}
$events = @(Get-Content -LiteralPath $path | ForEach-Object { $_ | ConvertFrom-Json })
$timeout = @($events | Where-Object stage -eq 'sdk_stderr_timeout')
$states = @($events | Where-Object stage -eq 'reauth_state')
if ($timeout.Count -ne 1 -or $timeout[0].data.pid -ne $pidExpected -or
    $timeout[0].data.error -cne 'vpn-v02-reauth-timeout' -or !$timeout[0].data.observed_at_utc -or
    ($states.data.state -join ',') -ne 'ready,failed' -or
    $states[-1].data.pid -ne $pidExpected -or $timeout[0].data.elapsed_ms -lt $states[0].data.elapsed_ms -or
    $events[-1].stage -ne 'gui_closed' -or $events[-1].data.event.gui.close.state -ne 'ready') {
    throw 'reauth_evidence_invalid'
}
[Console]::WriteLine('PASS live stderr allowlist, monotonic timestamps, ready to failed, persistent evidence and process cleanup')
