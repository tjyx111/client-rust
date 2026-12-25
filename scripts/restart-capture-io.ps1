function Invoke-RestartCommand([string]$File, [string]$Arguments, [int]$TimeoutMs) {
    $info = [Diagnostics.ProcessStartInfo]::new($File, $Arguments)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $child = [Diagnostics.Process]::Start($info)
    try {
        $stdout = $child.StandardOutput.ReadToEndAsync()
        $null = $child.StandardError.ReadToEndAsync()
        if (!$child.WaitForExit($TimeoutMs)) {
            $child.Kill()
            $null = $child.WaitForExit(1000)
            throw 'restart_command_timeout'
        }
        if ($child.ExitCode -ne 0 -or !$stdout.Wait(1000)) { throw 'restart_command_failed' }
        $stdout.Result
    } finally {
        $child.Dispose()
    }
}

function Invoke-RestartSsh([string]$RemoteCommand) {
    # Both call sites supply fixed commands with no double quotes or user input.
    $arguments = '-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5 root@192.168.56.103 "' + $RemoteCommand + '"'
    Invoke-RestartCommand (Get-Command ssh.exe).Source $arguments 10000
}

function Open-RestartEvidence([string]$Path) {
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false))
    $writer.AutoFlush = $true
    $writer
}

function Write-RestartEvidence($Writer, [string]$Line) {
    # Progress remains visible even if the evidence volume becomes unavailable.
    [Console]::Out.WriteLine($Line)
    $Writer.WriteLine($Line)
}

function Complete-RestartProbe($Probe, [string]$RunDir) {
    try {
        if (!$Probe.WaitForExit(1500)) {
            $Probe.Kill()
            if (!$Probe.WaitForExit(5000)) { throw 'probe_termination_timeout' }
        }
        $Probe.WaitForExit()
        $result = @{pid=$Probe.Id;code=$Probe.ExitCode}
        [IO.File]::WriteAllText(
            (Join-Path $RunDir 'probe-exit.json'),
            ($result | ConvertTo-Json -Compress)
        )
        $result
    } finally {
        $Probe.Dispose()
    }
}

function Stop-RestartGui($Sdk, [scriptblock]$RequestClose) {
    if ($Sdk.HasExited) { return $false }
    $forced = $false
    try {
        & $RequestClose
    } finally {
        if (!$Sdk.WaitForExit(30000)) {
            $Sdk.Kill()
            if (!$Sdk.WaitForExit(5000)) { throw 'gui_termination_timeout' }
            $forced = $true
        }
    }
    [bool]$forced
}
