param([string]$Directory, [int]$SdkPid, [string]$ManagedProbe, [string]$UnrelatedProbe)

$ErrorActionPreference = 'Stop'
function Read-QueueState {
    $snapshot = & $UnrelatedProbe --status $SdkPid
    if ($LASTEXITCODE -ne 0) { throw 'TCP queue status query failed' }
    $snapshot | ConvertFrom-Json
}

function Get-Percentile($sorted, [double]$fraction) {
    if ($sorted.Count) { $sorted[[int][Math]::Ceiling($sorted.Count * $fraction) - 1] }
}

foreach ($phase in @(
    @{name='low'; count=16; interval=250},
    @{name='burst8'; count=8; interval=0},
    @{name='burst24'; count=24; interval=0},
    @{name='burst48'; count=48; interval=0},
    @{name='burst96'; count=96; interval=0},
    @{name='recovery'; count=16; interval=250}
)) {
    $before = Read-QueueState
    $start = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() + 800
    $runs = @()
    try {
        foreach ($group in @('proxy','unrelated')) {
            $program = if ($group -eq 'proxy') { $ManagedProbe } else { $UnrelatedProbe }
            $stdout = Join-Path $Directory "queue-$($phase.name)-$group.csv"
            $stderr = Join-Path $Directory "queue-$($phase.name)-$group.log"
            $process = Start-Process -FilePath $program -ArgumentList @('--tcp-queue-client',$group,$phase.count,$phase.interval,$start) -RedirectStandardOutput $stdout -RedirectStandardError $stderr -WindowStyle Hidden -PassThru
            [void]$process.Handle
            $runs += @{group=$group; process=$process; stdout=$stdout; stderr=$stderr}
        }
        foreach ($run in $runs) {
            if (!$run.process.WaitForExit(15000)) { throw "TCP probe timed out in $($phase.name)" }
            if ($run.process.ExitCode -ne 0) { throw "TCP probe failed in $($phase.name) $($run.group)" }
        }
        $after = Read-QueueState
        $groups = foreach ($run in $runs) {
            $all = @(Import-Csv $run.stdout)
            if ($all.Count -ne $phase.count) { throw 'TCP probe sample count mismatch' }
            $connected = @($all | Where-Object connected -eq '1')
            $delivered = @($all | Where-Object marker -eq '1')
            $latency = @($connected | ForEach-Object {[long]$_.connect_us} | Sort-Object)
            [ordered]@{
                group=$run.group
                attempts=$all.Count
                connected=$connected.Count
                failed=$all.Count-$connected.Count
                marker_received=$delivered.Count
                p50_us=Get-Percentile $latency 0.50
                p95_us=Get-Percentile $latency 0.95
                p99_us=Get-Percentile $latency 0.99
                run_log=(Get-Content -LiteralPath $run.stderr -Raw).Trim()
                errors=@($all | Where-Object error -ne '0' | Group-Object error | ForEach-Object { @{code=$_.Name; count=$_.Count} })
            }
        }
        $summary = [ordered]@{
            phase=$phase.name
            interval_ms=$phase.interval
            scheduled_unix_ms=$start
            overflow_delta=$after.metrics.tcp_connect_overflow_total-$before.metrics.tcp_connect_overflow_total
            packet_reject_delta=$after.metrics.tcp_packet_queue_rejected_total-$before.metrics.tcp_packet_queue_rejected_total
            groups=@($groups)
            before=$before
            after=$after
        }
        $json = $summary | ConvertTo-Json -Depth 8 -Compress
        $json | Add-Content -LiteralPath (Join-Path $Directory 'tcp-queue-results.jsonl') -Encoding UTF8
        "tcp_queue_result=$json"
    } finally {
        foreach ($run in $runs) {
            if (!$run.process.HasExited) { $run.process.Kill(); [void]$run.process.WaitForExit(5000) }
            $run.process.Dispose()
        }
    }
    if ($phase.name -in @('low','burst8','burst24','burst48')) { Start-Sleep -Seconds 5 }
}
