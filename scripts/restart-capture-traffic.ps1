function Read-RestartGate {
    $raw = Invoke-RestartSsh 'cd /var/lib/vpn-dev-lab/resume-79aa270b && timeout 5s docker compose exec -T target python3 -B /fixture/gate.py status'
    $gate = ($raw -join '') | ConvertFrom-Json
    @{run_id=$gate.run_id;tcp=$gate.tcp;udp=$gate.udp}
}

function Assert-RestartGate {
    $gate = Read-RestartGate
    Note gate $gate
    if ($gate.run_id -cne '5cd4-restart' -or $gate.tcp -ne 'armed' -or $gate.udp -ne 'armed') {
        throw 'restart_gate_not_armed'
    }
}

function Sample-Restart([string]$Phase) {
    $sample = Read-State
    if ($null -eq $sample.metrics.trace -or @($sample.metrics.trace.events).Count -gt 6) {
        throw 'restart_trace_missing'
    }
    Note trace @{
        phase=$Phase
        sampled_at_unix_ms=$sample.sampled_at_unix_ms
        trace=$sample.metrics.trace
        state=$sample.state
        sent=$sample.metrics.tunnel_packets_sent_total
        received=$sample.metrics.tunnel_replies_delivered_total
    }
    $sample
}

function Invoke-RestartTraffic {
    $null = Sample-Restart before_acceleration
    $null = [HostOnlyGui]::Send($owner,273,102,$accel)
    Note accelerate @{node='node1';label='Host-Only';index=0}
    $launchClock = [Diagnostics.Stopwatch]::StartNew()
    do {
        $sample = Sample-Restart startup
        if ('failed' -in @($sample.state.admission,$sample.state.driver,$sample.state.worker,$sample.state.session)) {
            throw 'startup_failed'
        }
        if ($sample.state.worker -eq 'ready' -and $sample.state.driver -eq 'ready' -and $sample.state.session -eq 'ready') {
            break
        }
        if ($launchClock.Elapsed.TotalSeconds -ge 25) { throw 'startup_timeout' }
    } while ($true)
    Assert-RestartGate

    $probe = Start-Process -FilePath $probePath -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $RunDir 'probe.jsonl') `
        -RedirectStandardError (Join-Path $RunDir 'probe.stderr.txt')
    $probeClock = [Diagnostics.Stopwatch]::StartNew()
    $sampleFailure = $null
    $nextGateMs = 0
    $lastGate = ''
    $runFailure = $null
    $cleanupFailure = $null
    try {
        $null = $probe.Handle
        Note probe_start @{pid=$probe.Id}
        while (!$probe.HasExited) {
            if ($probeClock.Elapsed.TotalSeconds -ge 145) { throw 'probe_outer_deadline' }
            if (!$sampleFailure) {
                try { $null = Sample-Restart waiting_on_original_sockets }
                catch {
                    $sampleFailure = $_
                    Note trace_read_failed @{reason='status_read_failed'}
                }
            } else {
                $null = $probe.WaitForExit(250)
            }
            if (!$probe.HasExited -and $probeClock.ElapsedMilliseconds -ge $nextGateMs) {
                try {
                    $gate = Read-RestartGate
                    $snapshot = $gate | ConvertTo-Json -Compress
                    if ($snapshot -ne $lastGate) {
                        Note gate_status $gate
                        $lastGate = $snapshot
                    }
                } catch {
                    Note gate_status_failed @{reason='gate_query_failed'}
                }
                $nextGateMs = $probeClock.ElapsedMilliseconds + 3000
            }
        }
        if (!$sampleFailure) {
            for ($batch = 0; $batch -lt 12; $batch++) {
                $sample = Sample-Restart after_probe
                if ($sample.metrics.trace.pending -eq 0) { break }
            }
        }
    } catch {
        $runFailure = $_
    } finally {
        try { $probeExit = Complete-RestartProbe $probe $RunDir }
        catch {
            $cleanupFailure = $_
            Note probe_cleanup_failed @{reason='probe_terminal_cleanup_failed'}
        }
    }
    if (!$cleanupFailure) { Note probe_exit $probeExit }
    if ($runFailure) { throw $runFailure }
    if ($sampleFailure) { throw $sampleFailure }
    if ($cleanupFailure) { throw $cleanupFailure }
    if ($probeExit.code -ne 0) { throw 'probe_receive_failed' }
}
