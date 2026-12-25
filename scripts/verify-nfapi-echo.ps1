param(
    [switch]$ConfirmDriverTest,
    [switch]$Tunnel,
    [switch]$TcpConnectOnly,
    [switch]$TcpPend,
    [switch]$UnboundTcp,
    [switch]$TcpPost,
    [switch]$TcpPostChecksum,
    [switch]$TcpBlock,
    [switch]$TcpRuleFailure,
    [switch]$UdpReuse
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $ConfirmDriverTest) {
    throw 'Pass -ConfirmDriverTest to run the scoped Host-Only NFAPI diagnostic.'
}
if (@($Tunnel, $TcpConnectOnly, $TcpPend, $UdpReuse).Where({ $_ }).Count -gt 1) {
    throw 'Select one diagnostic mode.'
}
if ($UnboundTcp -and -not $TcpPend) {
    throw 'UnboundTcp requires TcpPend.'
}
if (($TcpPost -or $TcpPostChecksum -or $TcpBlock -or $TcpRuleFailure) -and -not $TcpPend) {
    throw 'TcpPost requires TcpPend.'
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location -LiteralPath $repo
try {
$manifest=Get-Content fixtures/design-freeze/netfilter-abi-x64.json -Raw|ConvertFrom-Json
$cl=(Get-Command cl.exe).Source.Replace('Hostx64\x86','Hostx64\x64')
$msvc=Split-Path (Split-Path (Split-Path (Split-Path $cl)))
$kits='C:\Program Files (x86)\Windows Kits\10'
$kit=Get-ChildItem "$kits\Lib" -Directory | Sort-Object Name -Descending | Select-Object -First 1
$include=@("$msvc\include","$kits\Include\$($kit.Name)\ucrt","$kits\Include\$($kit.Name)\shared","$kits\Include\$($kit.Name)\um")
$include+=@($manifest.sources | Where-Object path -match 'nfapi\.h$|nfevents\.h$' | ForEach-Object { Split-Path $_.path })
$dir=Join-Path (Resolve-Path target) 'nfapi-real-echo'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$source=(Resolve-Path fixtures/design-freeze/netfilter-real-echo.c).Path
$arguments=@('/nologo','/TC','/utf-8','/W4','/WX','/O2')+@($include|ForEach-Object {"/I$_"})+@($source, "/Fo$dir\probe.obj","/Fe$dir\probe.exe",'/link',"/LIBPATH:$msvc\lib\x64","/LIBPATH:$($kit.FullName)\ucrt\x64","/LIBPATH:$($kit.FullName)\um\x64",'Ws2_32.lib')
& $cl @arguments
if ($LASTEXITCODE -ne 0) { throw 'Probe build failed' }
$dir=(Resolve-Path target/nfapi-real-echo).Path
$py=@'
import selectors, socket
ip="192.168.56.103"
peer="192.168.56.1"
sel=selectors.DefaultSelector()
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
    udp.bind((ip,29472))
    tcp.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    tcp.bind((ip,29472))
    tcp.listen(4)
    sel.register(udp,selectors.EVENT_READ)
    sel.register(tcp,selectors.EVENT_READ)
    print("READY",flush=True)
    replies=0
    while replies < REPLY_LIMIT:
        for key,_ in sel.select(timeout=5):
            if key.fileobj is udp:
                msg,addr=udp.recvfrom(64)
                if addr[0]==peer and msg==b"echo":
                    udp.sendto(msg,addr)
                    replies+=1
                    print("UDP echo",flush=True)
            else:
                conn,addr=tcp.accept()
                with conn:
                    conn.settimeout(2)
                    if addr[0]==peer and conn.recv(TCP_SIZE,socket.MSG_WAITALL)==TCP_PAYLOAD:
                        conn.sendall(TCP_PAYLOAD)
                        replies+=1
                        print("TCP echo",flush=True)
'@
$tcpSize = if ($TcpPend) { '4096' } else { '4' }
$tcpPayload = if ($TcpPend) { 'b"T"*4096' } else { 'b"echo"' }
$py = $py.Replace('TCP_SIZE', $tcpSize).Replace('TCP_PAYLOAD', $tcpPayload)
if ($TcpBlock -or $TcpRuleFailure) {
    $py = $py.Replace('REPLY_LIMIT', '1')
} elseif ($UdpReuse) {
    $py = $py.Replace('REPLY_LIMIT', '6')
} elseif ($TcpConnectOnly -or $TcpPend) {
    $py = $py.Replace('REPLY_LIMIT', '2')
} elseif ($Tunnel) {
    $py = $py.Replace('REPLY_LIMIT', '1')
} else {
    $py = $py.Replace('REPLY_LIMIT', '10')
}
[IO.File]::WriteAllText("$dir/echo.py",$py,[Text.UTF8Encoding]::new($false))
$ssh=Start-Process -FilePath ssh.exe -ArgumentList '-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5 root@192.168.56.103 timeout 45s python3 -u -' -WindowStyle Hidden -PassThru -RedirectStandardInput "$dir/echo.py" -RedirectStandardOutput "$dir/echo.log" -RedirectStandardError "$dir/echo.err"
$null=$ssh.Handle

try {
$deadline=[DateTime]::UtcNow.AddSeconds(6)
do {
 if($ssh.HasExited){ Get-Content "$dir/echo.err"; throw 'Echo process exited' }
 $ready=Select-String -LiteralPath "$dir/echo.log" -SimpleMatch READY
 if(!$ready){Start-Sleep -Milliseconds 50}
} until ($ready -or [DateTime]::UtcNow -ge $deadline)
if(!$ready){throw 'Echo readiness timeout'}

$scenarios=@(
    'udp 192.168.56.1 192.168.56.103',
    'udp-child-out 192.168.56.1 192.168.56.103',
    'udp-child 192.168.56.1 192.168.56.103',
    'udp-child-deferred 192.168.56.1 192.168.56.103',
    'tcp-connect-child 192.168.56.1 192.168.56.103'
)
# Exit 1 is the expected diagnostic for a missing callback in these two comparisons.
$expected = @{ udp=1; 'udp-child-out'=1; 'udp-child'=0; 'udp-child-deferred'=0; 'tcp-connect-child'=0 }
if ($TcpConnectOnly) {
    $scenarios = @('tcp-connect-child 192.168.56.1 192.168.56.103')
} elseif ($TcpPend) {
    $mode = if ($TcpRuleFailure) { 'tcp-pend-rule-failure' } elseif ($TcpBlock) { 'tcp-pend-block' } elseif ($TcpPostChecksum) { 'tcp-pend-post-checksum' } elseif ($TcpPost) { 'tcp-pend-post' } elseif ($UnboundTcp) { 'tcp-pend-unbound' } else { 'tcp-pend-child' }
    $scenarios = @("$mode 192.168.56.1 192.168.56.103")
    $expected[$mode] = 0
}
if ($UdpReuse) {
    $scenarios = @('udp-child-reuse 192.168.56.1 192.168.56.103') * 3
    $expected['udp-child-reuse'] = 0
}
if ($Tunnel) {
    $scenarios = @('udp-child-tunnel 192.168.56.1 192.168.56.103')
    $expected['udp-child-tunnel'] = 0
    $bridge = (Resolve-Path fixtures/encrypted-udp-linux-bridge.py).Path
    $encoded = [Convert]::ToBase64String([IO.File]::ReadAllBytes($bridge))
    $env:SVPN_LINUX_BRIDGE_COMMAND = 'cd /root/lbs/private/simple-vpn && timeout 25s unshare --net python3 -B -c ''import base64; exec(base64.b64decode("' + $encoded + '"))'' /tmp/simple-vpn-sdk-c533f896/release/simple-vpn udp-only'
}
$ErrorActionPreference='Stop'
$j=Get-Content fixtures/design-freeze/netfilter-abi-x64.json -Raw|ConvertFrom-Json
foreach($asset in $j.artifacts) {
 if((Get-FileHash -LiteralPath $asset.path).Hash -ne $asset.sha256) { throw "Hash mismatch: $($asset.name)" }
}
$sys=Join-Path $env:SystemRoot 'System32\drivers\netfilter2.sys'
$sourceHash=(Get-FileHash -LiteralPath $sys).Hash
if($sourceHash -ne $j.artifacts[1].sha256){throw 'Existing SYS differs'}
function SnapshotRelated {
 Get-CimInstance Win32_SystemDriver | Where-Object Name -match 'xlacc|netfilter|wfp' | Sort-Object Name | ForEach-Object { "$($_.Name)|$($_.State)|$($_.PathName)" }
}
$before=@(SnapshotRelated)
$failed = $false
$mutex=[Threading.Mutex]::new($false,'Global\SimpleVpnClient.NetFilter2')
$held=$false
$created=$false
try {
 $held=$mutex.WaitOne(0)
 if(!$held){throw 'SDK mutex is held'}
 if(Get-CimInstance Win32_SystemDriver -Filter "Name='netfilter2'"){throw 'netfilter2 already exists'}
 sc.exe create netfilter2 type= kernel start= demand binPath= $sys
 if($LASTEXITCODE -ne 0){throw 'create failed'}
 $created=$true
 sc.exe start netfilter2
 if($LASTEXITCODE -ne 0){throw 'start failed'}
 $probe=(Resolve-Path target/nfapi-real-echo/probe.exe).Path
 $attempt = 0
 foreach($scenario in $scenarios) {
  $attempt++
  $mode,$address,$destination=$scenario.Split(' ')
  Write-Output "scenario=$mode address=$address"
  $program = $probe
  $probeArgs = ('"{0}" {1} {2} {3}' -f $j.artifacts[0].path,$mode,$address,$destination)
  if ($Tunnel) {
   $program = (Resolve-Path target/release/simple-vpn-client.exe).Path
   $probeArgs = ('--lab-nfapi-udp "{0}" "{1}" root@192.168.56.103 {2} {3} 192.0.2.2:27015' -f $probe,$j.artifacts[0].path,$address,$destination)
  }
  $logStem = "target/nfapi-real-echo/$mode-$address"
  if ($UdpReuse) { $logStem += "-$attempt" }
  $p=Start-Process -FilePath $program -ArgumentList $probeArgs -WindowStyle Hidden -PassThru -RedirectStandardOutput "$logStem.log" -RedirectStandardError "$logStem.err"
  $null=$p.Handle
  if (!$p.WaitForExit(32000)) {
    taskkill.exe /PID $p.Id /T /F
    if (!$p.WaitForExit(5000)) { throw 'Probe process tree did not exit.' }
    $failed = $true
    Write-Output 'probe_timeout=1'
  }
  $probeLog = Get-Content "$logStem.log" -Raw
  Write-Output $probeLog
  $probeErrors = Get-Content "$logStem.err" -Raw
  if ($probeErrors) { Write-Output $probeErrors }
  $code = $p.ExitCode
  Write-Output "probe_exit=$code"
  $p.Dispose()
  if ($code -ne $expected[$mode]) { $failed = $true }
  $echoExpected = if ($TcpBlock -or $TcpRuleFailure) { 0 } else { 1 }
  if ($probeLog -notmatch "control_echo=1 control_callbacks=0 control_connect_pid=0 target_echo=$echoExpected" -or
      $probeLog -notmatch 'nf_deleteRules=0 nf_free_returned=1' -or
      $probeLog -notmatch 'post_errors=0 .*active_after_free=0 workers_after_free=0') { $failed = $true }
  if ($mode -eq 'udp' -and $probeLog -notmatch 'send_callbacks=0 receive_callbacks=0') { $failed = $true }
  if ($mode -eq 'udp-child-out' -and $probeLog -notmatch 'send_callbacks=1 receive_callbacks=0') { $failed = $true }
  if ($Tunnel -and ($probeErrors -notmatch 'tun_target_requests=1 tun_snat=1' -or
      $probeLog -notmatch 'deferred_send_state=3 deferred_receive_state=3')) { $failed = $true }
  if ($UdpReuse -and ($probeLog -notmatch 'udp_post_reused direction=0 status=0' -or
      $probeLog -notmatch 'udp_post_reused direction=1 status=0' -or
      $probeLog -notmatch 'send_callbacks=1 receive_callbacks=1')) { $failed = $true }
 }
} finally {
 try {
  if($created) {
   $svc=Get-CimInstance Win32_SystemDriver -Filter "Name='netfilter2'"
   if ($svc.State -ne 'Stopped') {
    sc.exe stop netfilter2
    if($LASTEXITCODE -ne 0){throw 'Stop failed'}
    $deadline=[DateTime]::UtcNow.AddSeconds(5)
    do { $svc=Get-CimInstance Win32_SystemDriver -Filter "Name='netfilter2'" } while ($svc -and $svc.State -ne 'Stopped' -and [DateTime]::UtcNow -lt $deadline)
    if($svc -and $svc.State -ne 'Stopped'){throw 'Stop timeout'}
   }
   sc.exe delete netfilter2
   if($LASTEXITCODE -ne 0){throw 'Delete failed'}
  }
 } finally {
  if($held){$mutex.ReleaseMutex()}
  $mutex.Dispose()
 }
}
$after=@(SnapshotRelated)
if ((Get-FileHash -LiteralPath $sys).Hash -ne $sourceHash -or (Compare-Object $before $after)) {throw 'Post-state differs'}
Write-Output 'post_state_match=1'

if ($failed) { throw 'Unexpected NFAPI probe result' }
if (-not $ssh.WaitForExit(3000) -or $ssh.ExitCode -ne 0) {
    throw 'Echo target did not complete the expected exchanges.'
}
} finally {
    if (-not $ssh.WaitForExit(47000)) {
        $ssh.Kill()
        $ssh.WaitForExit()
    }
    Get-Content "$dir/echo.log"
    Write-Output "echo_exit=$($ssh.ExitCode)"
    $ssh.Dispose()
}
} finally {
    Pop-Location
}
