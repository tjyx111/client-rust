param([Parameter(Mandatory=$true)][string]$RunDir,[switch]$ConfirmDriverTest,[switch]$ReauthTimeout)
$ErrorActionPreference = 'Stop'
if (!$ConfirmDriverTest) { throw 'ConfirmDriverTest is required for the live run' }
. (Join-Path $PSScriptRoot 'restart-capture-io.ps1')
$RunDir = (Resolve-Path -LiteralPath $RunDir).Path
foreach ($name in @('evidence.jsonl', 'probe.jsonl', 'probe.stderr.txt', 'probe-exit.json')) {
    if (Test-Path -LiteralPath (Join-Path $RunDir $name)) { throw 'restart_evidence_already_exists' }
}
$sdkPath = Join-Path $RunDir 'simple-vpn-client.exe'
$probePath = Join-Path $RunDir 'cs2.exe'
if ((Get-FileHash -LiteralPath $sdkPath).Hash -ne 'C91189AF464E0EA2AF28606F8DBCD13A92BEB43C54680DE86C0DDBA1ED16BB66' -or
    (Get-FileHash -LiteralPath $probePath).Hash -ne '18538511D5E4473C4C13176CFFEAA0281C83B8F0A61A5C38F8FD66E3181F239E') {
    throw 'restart_artifact_hash_mismatch'
}
if (Get-CimInstance Win32_SystemDriver -Filter "Name='netfilter2'") { throw 'netfilter2_preexisting' }
$config = Get-Content -LiteralPath (Join-Path $RunDir 'cs2-client.json') -Raw | ConvertFrom-Json
if ($config.trace -ne $true -or $config.control_plane -ne 'https://192.168.56.103:31880' -or !$config.vpn_v02) {
    throw 'restart_config_mismatch'
}
if ((Get-Content -LiteralPath (Join-Path $RunDir 'cs2-game-path.txt') -Raw).Trim() -ne $probePath) {
    throw 'restart_probe_selection_mismatch'
}
Add-Type @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class HostOnlyGui {
    [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr w,int id);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr w,out uint pid);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] private static extern IntPtr SendMessageTimeoutW(IntPtr w,uint m,UIntPtr a,IntPtr b,uint f,uint ms,out UIntPtr result);
    public static IntPtr Control(IntPtr owner,int id,uint pid) {
        IntPtr w=GetDlgItem(owner,id);
        uint actual;
        if(w==IntPtr.Zero || GetWindowThreadProcessId(w,out actual)==0 || actual!=pid)
            throw new InvalidOperationException("control_owner_"+id);
        return w;
    }
    public static long Send(IntPtr w,uint m,uint a,IntPtr b) {
        UIntPtr result;
        if(SendMessageTimeoutW(w,m,new UIntPtr(a),b,3,2000,out result)==IntPtr.Zero)
            throw new InvalidOperationException("message_delivery_"+m);
        return unchecked((long)result.ToUInt64());
    }
    public static void Input(IntPtr w,string value) {
        IntPtr ptr=Marshal.StringToHGlobalUni(value);
        try { if(Send(w,12,0,ptr)==0) throw new InvalidOperationException("input_rejected"); }
        finally { Marshal.ZeroFreeGlobalAllocUnicode(ptr); }
    }
    public static string Text(IntPtr w,uint message,uint index,int cap) {
        IntPtr ptr=Marshal.AllocHGlobal(cap*2);
        try {
            Marshal.WriteInt16(ptr,0);
            if(Send(w,message,index,ptr)<0) throw new InvalidOperationException("text_read_failed");
            return Marshal.PtrToStringUni(ptr);
        } finally { Marshal.FreeHGlobal(ptr); }
    }
}
'@
function Note($stage,$data) {
    $line = @{at=[DateTimeOffset]::Now.ToString('o');stage=$stage;data=$data} | ConvertTo-Json -Depth 16 -Compress
    if (!$script:captureFailed) {
        try { Write-RestartEvidence $writer $line }
        catch {
            $script:captureFailed = $true
            [Console]::Error.WriteLine('restart_evidence_write_failed')
        }
    } else {
        [Console]::Out.WriteLine($line)
    }
}
function Read-State {
    if ($ReauthTimeout) {
        $raw = Invoke-RestartCommand $statusProbe "--status $($sdk.Id)" 3000
        return (($raw -join '') | ConvertFrom-Json)
    }
    $raw = & $statusProbe --status $sdk.Id 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'status_pipe_unavailable' }
    ($raw -join '') | ConvertFrom-Json
}
function Wait-For($seconds,[scriptblock]$check,[string]$reason) {
    $end = [DateTimeOffset]::Now.AddSeconds($seconds)
    do {
        if (& $check) { return }
        Start-Sleep -Milliseconds 100
    } while ([DateTimeOffset]::Now -lt $end)
    throw $reason
}
$statusProbe = (Resolve-Path (Join-Path $PSScriptRoot '../target/release/examples/managed-udp-probe.exe')).Path
$sdk = $null
$owner = [IntPtr]::Zero
$failed = $false
$script:captureFailed = $false
$script:timeoutRecorded = $false
$stderrCapture = $null
$err = $null
if ($ReauthTimeout) {
    . (Join-Path $PSScriptRoot 'reauth-timeout-capture.ps1')
    $stderrCapture = [ReauthTimeoutCapture]::new()
    $captureClock = [Diagnostics.Stopwatch]::StartNew()
}
$writer = Open-RestartEvidence (Join-Path $RunDir 'evidence.jsonl')
try {
    if (!$ReauthTimeout) {
        . (Join-Path $PSScriptRoot 'restart-capture-traffic.ps1')
        Assert-RestartGate
    }
    try {
        $raw = Invoke-RestartSsh 'cat /var/lib/vpn-dev-lab/resume-79aa270b/sdk-register.json'
        $cred = $raw | ConvertFrom-Json
    } catch {
        throw 'controlled_credential_unavailable_or_invalid'
    } finally {
        $raw = $null
    }
    if (!$cred.username -or !$cred.password) { throw 'controlled_credential_missing_fields' }
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $sdkPath
    $info.Arguments = '--gui'
    $info.CreateNoWindow = $true
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $sdk = [Diagnostics.Process]::Start($info)
    $actualSdkPid = $sdk.Id
    $null = $sdk.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
    if ($ReauthTimeout) { $err = $stderrCapture.ReadAsync($sdk.StandardError, $captureClock) }
    else { $err = $sdk.StandardError.ReadToEndAsync() }
    Note gui_start @{pid=$sdk.Id;entry=$info.Arguments}
    Wait-For 8 {
        $sdk.Refresh()
        $sdk.MainWindowHandle -ne [IntPtr]::Zero
    } gui_window_timeout
    $owner = $sdk.MainWindowHandle
    $actual = [uint32]0
    if ([HostOnlyGui]::GetWindowThreadProcessId($owner,[ref]$actual) -eq 0 -or $actual -ne $sdk.Id) { throw 'window_owner_mismatch' }
    $user = [HostOnlyGui]::Control($owner,110,$sdk.Id)
    $password = [HostOnlyGui]::Control($owner,111,$sdk.Id)
    $login = [HostOnlyGui]::Control($owner,101,$sdk.Id)
    $combo = [HostOnlyGui]::Control($owner,112,$sdk.Id)
    $guiStatus = [HostOnlyGui]::Control($owner,113,$sdk.Id)
    $accel = [HostOnlyGui]::Control($owner,102,$sdk.Id)
    for ($attempt=1; $attempt -le 3; $attempt++) {
        [HostOnlyGui]::Input($user,$cred.username)
        [HostOnlyGui]::Input($password,$cred.password)
        $handler = [HostOnlyGui]::Send($owner,273,101,$login)
        $cleared = [HostOnlyGui]::Send($password,14,0,[IntPtr]::Zero) -eq 0
        Note login_submit @{attempt=$attempt;handler=$handler;password_cleared=$cleared}
        if (!$cleared) { throw 'login_submit_not_confirmed' }
        $deadline = [DateTimeOffset]::Now.AddSeconds(25)
        $previous = ''
        do {
            $s = Read-State
            $serialized = $s.state.gui | ConvertTo-Json -Depth 12 -Compress
            if ($serialized -ne $previous) {
                Note login_state @{attempt=$attempt;sampled_at_unix_ms=$s.sampled_at_unix_ms;gui=$s.state.gui;driver=$s.state.driver}
                $previous = $serialized
            }
            if ($s.state.gui.result.state -eq 'failed' -or $s.state.gui.submit.state -eq 'failed') { throw 'gui_login_failed' }
            if ($s.state.gui.result.state -eq 'ready') { break }
        } while ([DateTimeOffset]::Now -lt $deadline)
        if ($s.state.gui.result.state -ne 'ready') { throw 'gui_login_timeout' }
        $count = [HostOnlyGui]::Send($combo,326,0,[IntPtr]::Zero)
        if ($count -lt 0 -or $count -gt 128) { throw 'line_count_invalid' }
        $labels = @()
        $nodeIndex = -1
        for ($i=0; $i -lt $count; $i++) {
            $length = [HostOnlyGui]::Send($combo,329,$i,[IntPtr]::Zero)
            if ($length -lt 1 -or $length -gt 256) { throw 'line_label_invalid' }
            $label = [HostOnlyGui]::Text($combo,328,$i,257)
            if ($label -ceq 'Host-Only' -and $count -eq 1) {
                if ($nodeIndex -ne -1) { throw 'node1_ambiguous' }
                $nodeIndex = $i
            }
            $labels += $label
        }
        Note lines @{attempt=$attempt;count=$count;node1_index=$nodeIndex;labels=$labels;selected=[HostOnlyGui]::Send($combo,327,0,[IntPtr]::Zero)}
        if ($nodeIndex -ge 0) { break }
        if ($attempt -lt 3) { Start-Sleep -Seconds 5 }
    }
    $cred = $null
    if ($nodeIndex -ne 0 -or [HostOnlyGui]::Send($combo,327,0,[IntPtr]::Zero) -ne 0) { throw 'node1_not_confirmed_in_gui_list' }
    if ($ReauthTimeout) {
        $null = [HostOnlyGui]::Send($owner,273,102,$accel)
        Note accelerate @{label='Host-Only';index=0;pid=$sdk.Id;elapsed_ms=$captureClock.ElapsedMilliseconds}
        Wait-ReauthTimeout
    } else { Invoke-RestartTraffic }
} catch {
    $failed = $true
    Note stop @{reason=$_.Exception.Message}
} finally {
    try {
        $cred = $null
        if ($sdk) {
            try {
                $forced = Stop-RestartGui $sdk {
                    if ($owner -ne [IntPtr]::Zero) {
                        $null = [HostOnlyGui]::Send($owner,16,0,[IntPtr]::Zero)
                    }
                }
                if ($forced -or $sdk.ExitCode -ne 0) { $failed = $true }
                Note gui_exit @{code=$sdk.ExitCode;pid=$sdk.Id;forced=$forced}
                if (!$err -or !$err.Wait(3000)) { throw 'gui_stderr_drain_failed' }
                if ($ReauthTimeout) {
                    Write-ReauthTimeout
                    Write-ReauthGuiClosed
                } else {
                    foreach ($line in ($err.GetAwaiter().GetResult() -split '\r?\n')) {
                        if ($line -match '^\{"event":"sdk_gui_closed"') { Note gui_closed ($line | ConvertFrom-Json) }
                    }
                }
            } catch {
                $failed = $true
                [Console]::Error.WriteLine('restart_gui_cleanup_failed')
            } finally {
                $sdk.Dispose()
            }
        }
        $drivers = @(Get-CimInstance Win32_SystemDriver -Filter "Name LIKE '%netfilter%'" | Select-Object Name,State,StartMode)
        Note driver_postcheck $drivers
        if ($drivers | Where-Object Name -eq 'netfilter2') {
            $failed = $true
            [Console]::Error.WriteLine('restart_driver_cleanup_required')
        }
        if ($ReauthTimeout -and $sdk) {
            $pipe = '\\.\pipe\simple-vpn-client-status-' + $actualSdkPid
            $pipePresent = [IO.Directory]::GetFiles('\\.\pipe\') -contains $pipe
            Note status_pipe_postcheck @{pid=$actualSdkPid;present=$pipePresent}
            if ($pipePresent) { $failed = $true }
        }
    } finally {
        try { $writer.Dispose() } catch {
            $script:captureFailed = $true
            [Console]::Error.WriteLine('restart_evidence_close_failed')
        }
    }
}
if ($failed -or $script:captureFailed) { exit 1 }
