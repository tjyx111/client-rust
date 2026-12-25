param([Parameter(Mandatory=$true)][string]$RunDir)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../restart-capture-io.ps1')
$RunDir = (Resolve-Path -LiteralPath $RunDir).Path
$file = Join-Path $RunDir 'evidence.jsonl'
$writer = Open-RestartEvidence $file
$reader = $null
$secondWriterRejected = $false
try {
    $reader = [IO.File]::Open($file, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    Write-RestartEvidence $writer '{"stage":"trace_first"}'
    try {
        $second = [IO.File]::Open($file, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
        $second.Dispose()
    } catch [IO.IOException] {
        $secondWriterRejected = $true
    }
    if (!$secondWriterRejected) { throw 'second writer was accepted' }
    Write-RestartEvidence $writer '{"stage":"trace_second"}'
} finally {
    if ($reader) { $reader.Dispose() }
    $writer.Dispose()
}
if (@(Get-Content -LiteralPath $file).Count -ne 2) { throw 'lost trace record with shared reader' }

$marker = Join-Path $RunDir 'gui-close.txt'
$fakeGuiScript = Join-Path $RunDir 'fake-gui.ps1'
@'
param([string]$Marker)
$deadline = [DateTimeOffset]::UtcNow.AddSeconds(8)
while (![IO.File]::Exists($Marker) -and [DateTimeOffset]::UtcNow -lt $deadline) {
    Start-Sleep -Milliseconds 20
}
if (![IO.File]::Exists($Marker)) { exit 2 }
exit 0
'@ | Set-Content -LiteralPath $fakeGuiScript -Encoding Ascii
$fakeProbeScript = Join-Path $RunDir 'fake-probe.ps1'
@'
[Console]::WriteLine('{"event":"receive","protocol":"tcp","result":"matched"}')
[Console]::WriteLine('{"event":"receive","protocol":"udp","result":"matched"}')
[Console]::WriteLine('{"event":"cleanup","result":"ok"}')
exit 0
'@ | Set-Content -LiteralPath $fakeProbeScript -Encoding Ascii
$powershell = Join-Path $PSHOME 'powershell.exe'
$guiArgs = '-NoProfile -File "' + $fakeGuiScript + '" "' + $marker + '"'
$probeArgs = '-NoProfile -File "' + $fakeProbeScript + '"'
$gui = Start-Process -FilePath $powershell -ArgumentList $guiArgs -WindowStyle Hidden -PassThru
$probe = $null
$writeFailed = $false
$probeOutput = Join-Path $RunDir 'probe.jsonl'
try {
    $probe = Start-Process -FilePath $powershell -ArgumentList $probeArgs -WindowStyle Hidden -PassThru -RedirectStandardOutput $probeOutput
    $null = $probe.Handle
    Write-RestartEvidence $writer '{"stage":"progress_after_injected_failure"}'
} catch [ObjectDisposedException] {
    $writeFailed = $true
} finally {
    try {
        if ($probe) { $terminal = Complete-RestartProbe $probe $RunDir }
    } finally {
        try {
            $forced = Stop-RestartGui $gui { [IO.File]::WriteAllText($marker, 'close') }
            if ($forced -or $gui.ExitCode -ne 0) { throw 'fake GUI cleanup did not complete normally' }
        } finally {
            $gui.Dispose()
        }
    }
}
$events = @(Get-Content -LiteralPath $probeOutput | ForEach-Object { $_ | ConvertFrom-Json })
if (!$writeFailed -or $terminal.code -ne 0 -or $events.Count -ne 3 -or $events[-1].event -ne 'cleanup') {
    throw 'write fault did not preserve probe terminal evidence'
}
$timedOut = $false
try {
    $null = Invoke-RestartCommand $powershell '-NoProfile -Command "Start-Sleep -Seconds 30"' 500
} catch {
    if ($_.Exception.Message -ne 'restart_command_timeout') { throw }
    $timedOut = $true
}
if (!$timedOut) { throw 'child process deadline was not enforced' }
[Console]::WriteLine('PASS shared reader, exclusive writer, progress on write failure, independent probe evidence, graceful cleanup')
[Console]::WriteLine('PASS local child process deadline')
