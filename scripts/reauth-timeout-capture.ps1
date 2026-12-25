Add-Type @'
using System;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;

public sealed class ReauthTimeoutCapture {
    public sealed class Entry {
        public readonly string Line;
        public readonly DateTimeOffset Utc = DateTimeOffset.UtcNow;
        public readonly long ElapsedMs;
        public Entry(string line, Stopwatch clock) {
            Line = line;
            ElapsedMs = clock.ElapsedMilliseconds;
        }
    }

    public volatile Entry Timeout;
    public volatile Entry Closed;

    public async Task ReadAsync(StreamReader reader, Stopwatch clock) {
        string line;
        while ((line = await reader.ReadLineAsync().ConfigureAwait(false)) != null) {
            if (Timeout == null && line == "vpn-v02-reauth-timeout")
                Timeout = new Entry(line, clock);
            if (Closed == null && line.StartsWith("{\"event\":\"sdk_gui_closed\"", StringComparison.Ordinal))
                Closed = new Entry(line, clock);
        }
    }
}
'@

function Get-ReauthSessionState($Sample) {
    $states = @($Sample.state.driver, $Sample.state.worker, $Sample.state.session)
    if (@($states | Where-Object { $_ -eq 'failed' }).Count -eq 3) { return 'failed' }
    if ('failed' -in $states) { return 'partial_failure' }
    if (@($states | Where-Object { $_ -eq 'ready' }).Count -eq 3) { return 'ready' }
    'pending'
}

function Write-ReauthTimeout {
    if ($stderrCapture.Timeout -and !$script:timeoutRecorded) {
        $event = $stderrCapture.Timeout
        Note sdk_stderr_timeout @{
            pid=$sdk.Id; error=$event.Line; observed_at_utc=$event.Utc.ToString('o'); elapsed_ms=$event.ElapsedMs
        }
        $script:timeoutRecorded = $true
    }
}

function Write-ReauthGuiClosed {
    $closed = $stderrCapture.Closed
    if (!$closed) { throw 'gui_close_state_missing' }
    $event = $closed.Line | ConvertFrom-Json
    Note gui_closed @{
        pid=$sdk.Id;observed_at_utc=$closed.Utc.ToString('o');elapsed_ms=$closed.ElapsedMs;event=$event
    }
    if ($event.event -cne 'sdk_gui_closed' -or $event.gui.close.state -ne 'ready') {
        throw 'gui_close_state_incomplete'
    }
}

function Wait-ReauthTimeout {
    $startupDeadline = $captureClock.ElapsedMilliseconds + 25000
    $readyAt = $null
    $lastState = ''
    do {
        Write-ReauthTimeout
        $sample = Read-State
        $elapsed = $captureClock.ElapsedMilliseconds
        $state = Get-ReauthSessionState $sample
        Note reauth_status @{pid=$sdk.Id;elapsed_ms=$elapsed;sample=$sample}
        if ($state -ne $lastState) {
            Note reauth_state @{pid=$sdk.Id;state=$state;elapsed_ms=$elapsed;sampled_at_unix_ms=$sample.sampled_at_unix_ms}
            $lastState = $state
        }
        if ($null -eq $readyAt) {
            if ($state -eq 'ready') { $readyAt = $elapsed }
            elseif ($state -ne 'pending' -or $elapsed -ge $startupDeadline) { throw 'reauth_initial_session_not_ready' }
        } elseif ($state -eq 'failed' -and $script:timeoutRecorded) {
            return
        } elseif ($elapsed -ge ($readyAt + 120000)) {
            throw 'reauth_timeout_evidence_incomplete'
        }
        Start-Sleep -Milliseconds 250
    } while ($true)
}
