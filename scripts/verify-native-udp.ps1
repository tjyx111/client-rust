param([switch]$ConfirmDriverTest, [string]$LinuxBridgePath, [switch]$DirectUdp, [switch]$Download)
if (-not $ConfirmDriverTest) { throw 'Pass -ConfirmDriverTest for the Host-Only diagnostic.' }
$ErrorActionPreference='Stop'
$dir=Join-Path (Resolve-Path target) 'native-udp-proxy-e2e'
if ($DirectUdp) {
  if (!$LinuxBridgePath) {throw 'Direct UDP requires a Linux fixture path'}
  $dir=Join-Path (Resolve-Path target) 'native-udp-direct-e2e'
}
if ($Download) {
  if (!$DirectUdp) {throw 'Download requires -DirectUdp'}
  $dir=Join-Path (Resolve-Path target) ('native-udp-download-{0}' -f [Guid]::NewGuid().ToString('N'))
}
New-Item -ItemType Directory -Force $dir | Out-Null
$gate=Join-Path $dir 'go'
if(Test-Path $gate){Remove-Item -LiteralPath $gate}
$child=@'
param($gate)
$ErrorActionPreference='Stop'
$until=[DateTime]::UtcNow.AddSeconds(20)
while(!(Test-Path $gate)){if([DateTime]::UtcNow -ge $until){throw 'no SDK ready'}; Start-Sleep -Milliseconds 20}
for($round=0;$round -lt 2;$round++){
  $s=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Parse('192.168.56.1'),49263))
  try {
    $s.Client.ReceiveTimeout=2500
    $s.Connect('192.168.56.103',29472)
    for($index=0;$index -lt 4;$index++){
      $value="native-$round-$index"
      $b=[Text.Encoding]::ASCII.GetBytes($value)
      [void]$s.Send($b,$b.Length)
      $from=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
      $reply=[Text.Encoding]::ASCII.GetString($s.Receive([ref]$from))
      if($reply -ne $value){throw "unexpected $reply"}
      Write-Output "echo=$reply"
    }
  } finally { $s.Dispose() }
}
'@
Set-Content -LiteralPath (Join-Path $dir 'client.ps1') -Value $child -Encoding UTF8
$echo=@'
import socket,struct,select
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
control=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
control.bind(("192.168.56.103",29472))
tunnel=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
tunnel.bind(("192.168.56.103",31000))
print("ready",flush=True)
seq=0
previous=None
old_port=None
for i in range(9):
 ready,_,_=select.select([control,tunnel],[],[],19)
 if not ready: raise RuntimeError("missing input")
 sock=ready[0]
 data,addr=sock.recvfrom(1472)
 if sock is control:
  assert data==b"*"
  control.sendto(data,addr)
  continue
 prefix=data[:12]
 plain=ChaCha20Poly1305(bytes([1])*32).decrypt(bytes(4)+prefix[4:],data[12:],prefix)
 payload=plain[36:]
 packet=bytearray(plain[8:])
 packet[12:16],packet[16:20]=packet[16:20],packet[12:16]
 packet[20:22],packet[22:24]=packet[22:24],packet[20:22]
 packet[26:28]=bytes(2)
 if payload==b"native-0-3":
  previous=bytes(packet)
  old_port=bytes(packet[22:24])
 def reply(p,n):
  h=prefix[:4]+struct.pack("!Q",n)
  tunnel.sendto(h+ChaCha20Poly1305(bytes([2])*32).encrypt(bytes(4)+h[4:],plain[:8]+p,h),addr)
 if payload==b"native-1-0":
  assert previous and packet[22:24]!=old_port
  reply(previous,seq)
  seq+=1
  print("late_old_port_sent=1 rebound_virtual_port_changed=1",flush=True)
 reply(packet,seq)
 seq+=1
 print("forwarded="+payload.decode(),flush=True)
'@
Set-Content -LiteralPath (Join-Path $dir 'echo.py') -Value $echo -Encoding ascii
if ($LinuxBridgePath) {
  if ($LinuxBridgePath -cnotmatch '^/tmp/[a-zA-Z0-9_-]+/bridge\.py$') {throw 'Expected a scoped /tmp bridge path'}
  @'
import socket
with socket.socket(type=socket.SOCK_DGRAM) as control:
    control.bind(("192.168.56.103",29472))
    control.settimeout(20)
    print("ready",flush=True)
    data,addr=control.recvfrom(1472)
    assert data==b"*"
    control.sendto(data,addr)
    print("direct_control_requests=1",flush=True)
'@ | Set-Content -LiteralPath (Join-Path $dir 'echo.py') -Encoding ascii
}

function Read-BridgeBytes($stream, [int]$size) {
  $buffer=[byte[]]::new($size)
  $offset=0
  $deadline=[Diagnostics.Stopwatch]::StartNew()
  while ($offset -lt $size) {
    $remaining=5000-[int]$deadline.ElapsedMilliseconds
    if ($remaining -le 0) {throw "bridge read timeout after $offset of $size bytes"}
    $read=$stream.ReadAsync($buffer,$offset,$size-$offset)
    if (!$read.Wait($remaining)) {throw "bridge read timeout after $offset of $size bytes"}
    if ($read.Result -eq 0) {throw "bridge closed after $offset of $size bytes"}
    $offset+=$read.Result
  }
  return ,$buffer
}

$sshOptions='-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5 root@192.168.56.103'
if ($Download) {
  $downloadServer=$LinuxBridgePath -replace '/bridge\.py$', '/native-udp-download.py'
  $echoProc=Start-Process ssh.exe -ArgumentList "$sshOptions timeout 30s python3 -B $downloadServer direct" -RedirectStandardOutput (Join-Path $dir 'echo.log') -RedirectStandardError (Join-Path $dir 'echo.err') -WindowStyle Hidden -PassThru
} else {
  $echoProc=Start-Process ssh.exe -ArgumentList "$sshOptions timeout 30s python3 -u -" -RedirectStandardInput (Join-Path $dir 'echo.py') -RedirectStandardOutput (Join-Path $dir 'echo.log') -RedirectStandardError (Join-Path $dir 'echo.err') -WindowStyle Hidden -PassThru
}
$null=$echoProc.Handle
$targetProc=$null
$sdk=$null
$bridge=$null
$relay=$null
try {
  $deadline=[DateTime]::UtcNow.AddSeconds(8)
  do { if($echoProc.HasExited){throw 'echo server exited'}; if([DateTime]::UtcNow -ge $deadline){throw 'echo ready timeout'}; Start-Sleep -Milliseconds 50 } until (Select-String -Path (Join-Path $dir 'echo.log') -Pattern '^ready$' -Quiet)
  if ($DirectUdp) {
    $probe=Join-Path $dir ('native-udp-probe-{0}.exe' -f $PID)
    if ($Download) {
      $fixture='fixtures/native-udp-download.cs'
      $targetArgs='"{0}" "{1}"' -f $gate,(Join-Path $dir 'sdk-file')
    } else {
      $fixture='fixtures/native-udp-probe.cs'
      $targetArgs='"{0}"' -f $gate
    }
    Add-Type -Path (Resolve-Path $fixture) -OutputAssembly $probe -OutputType ConsoleApplication
    $targetProc=Start-Process $probe -ArgumentList $targetArgs -RedirectStandardOutput (Join-Path $dir 'client.log') -RedirectStandardError (Join-Path $dir 'client.err') -WindowStyle Hidden -PassThru
    Write-Output "target_pid=$($targetProc.Id) target_exe=$probe"
  } else {
    $targetProc=Start-Process powershell.exe -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',(Join-Path $dir 'client.ps1'),$gate) -RedirectStandardOutput (Join-Path $dir 'client.log') -RedirectStandardError (Join-Path $dir 'client.err') -WindowStyle Hidden -PassThru
  }
  $null=$targetProc.Handle
  $m=Get-Content fixtures/design-freeze/netfilter-abi-x64.json -Raw | ConvertFrom-Json
  $config=@{version=1;pid=$targetProc.Id;target='192.168.56.103:29472';peer='192.168.56.103:31000';binding='01020304123400650afa0002';policy=@{version=1;scope=@{game_id='nfapi-echo';platform=3;game_area=0;proxy_mode='process'};owned_processes=@('powershell.exe');dns_default='direct';rules=@(@{id='proxy';priority=0;match=@{protocols=@('UDP');ports=@('29472')};action='proxy'})}}
  if ($LinuxBridgePath) {
    $binary='/root/lbs/private/simple-vpn/target/release/simple-vpn'
    if ($DirectUdp) {
      $config.policy.owned_processes=@([IO.Path]::GetFileName($probe))
      $launcher=$LinuxBridgePath -replace '/bridge\.py$', '/direct-udp-linux.py'
      $remote="python3 -B $launcher $LinuxBridgePath $binary"
      if ($Download) {$remote+=' download'}
    } else {
      $relay=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Loopback,0))
      $relay.Client.ReceiveTimeout=3500
      $config.peer=$relay.Client.LocalEndPoint.ToString()
      $remote="timeout -k 3 40 unshare --net --mount --propagation private python3 -B $LinuxBridgePath $binary native-udp"
    }
    $ssh=[Diagnostics.ProcessStartInfo]::new('ssh.exe',"-o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5 root@192.168.56.103 cd /root/lbs/private/simple-vpn && $remote")
    $ssh.UseShellExecute=$false
    $ssh.CreateNoWindow=$true
    $ssh.RedirectStandardInput=$true
    $ssh.RedirectStandardOutput=$true
    $ssh.RedirectStandardError=$true
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $bridge=[Diagnostics.Process]::Start($ssh)
    $bridgeErrors=$bridge.StandardError.ReadToEndAsync()
    $bridgeOut=$bridge.StandardOutput.BaseStream
    $bridgeIn=$bridge.StandardInput.BaseStream
    $record=Read-BridgeBytes $bridgeOut 76
    Write-Output "windows_stage=ssh_record elapsed_ms=$($clock.ElapsedMilliseconds) bytes=$($record.Length)"
  }
  $cfg=Join-Path $dir 'session.json'
  $config | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $cfg -Encoding ascii
  $info=[Diagnostics.ProcessStartInfo]::new((Resolve-Path target/release/simple-vpn-client.exe))
  $info.UseShellExecute=$false
  $info.CreateNoWindow=$true
  $info.RedirectStandardInput=$true
  $info.RedirectStandardOutput=$true
  $info.RedirectStandardError=$true
  $info.Arguments = '"{0}" "{1}" "{2}"' -f $m.artifacts[0].path,$m.artifacts[1].path,$cfg
  $sdk=[Diagnostics.Process]::Start($info)
  $err=$sdk.StandardError.ReadToEndAsync()
  if (!$LinuxBridgePath) {
    $record=[byte[]]::new(76)
    [byte[]]$header=1,2,3,4,18,52,0,101,10,250,0,2
    [Array]::Copy($header,$record,12)
    for($i=12;$i -lt 76;$i++){ $record[$i]=1+[int]($i -ge 44) }
  }
  try {
    $sdk.StandardInput.BaseStream.Write($record,0,$record.Length)
    $sdk.StandardInput.BaseStream.Flush()
    if ($LinuxBridgePath) { Write-Output "windows_stage=sdk_stdin elapsed_ms=$($clock.ElapsedMilliseconds) bytes=$($record.Length)" }
  } finally { [Array]::Clear($record,0,$record.Length) }
  $line=$sdk.StandardOutput.ReadLineAsync()
  $deadline=[DateTime]::UtcNow.AddSeconds(12)
  $ready=$false
  while(!$ready -and [DateTime]::UtcNow -lt $deadline) {
    if(!$line.Wait(100)){continue}
    $value=$line.Result
    if($null -eq $value){break}
    Write-Output $value
    $ready=$value -eq 'native_udp_ready=1'
    if(!$ready){$line=$sdk.StandardOutput.ReadLineAsync()}
  }
  if($ready){
    if ($DirectUdp) {
      $controlArgs='control'
      $controlTimeout=4000
      if ($Download) {
        $controlArgs='direct "{0}"' -f (Join-Path $dir 'direct-file')
        $controlTimeout=9500
      }
      $controlProcess=Start-Process $probe -ArgumentList $controlArgs -RedirectStandardOutput (Join-Path $dir 'control.log') -RedirectStandardError (Join-Path $dir 'control.err') -WindowStyle Hidden -PassThru
      $null=$controlProcess.Handle
      if (!$controlProcess.WaitForExit($controlTimeout)) {
        $controlProcess.Kill()
        throw 'direct control timeout'
      }
      Get-Content (Join-Path $dir 'control.log')
      if ($controlProcess.ExitCode -ne 0) {throw "direct control failed (exit=$($controlProcess.ExitCode))"}
      Write-Output "control_echo=1 control_pid=$($controlProcess.Id)"
    } else {
    $control=[Net.Sockets.UdpClient]::new()
    try {
      $control.Client.ReceiveTimeout=2000
      $control.Connect('192.168.56.103',29472)
      [void]$control.Send([byte[]](42),1)
      $from=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
      if($control.Receive([ref]$from)[0] -ne 42){throw 'control echo mismatch'}
      Write-Output 'control_echo=1'
    } finally {$control.Dispose()}
    }
    New-Item -ItemType File $gate | Out-Null
    if ($Download) {
      if (!$targetProc.WaitForExit(16000)) {throw 'SDK download timeout'}
      if ($targetProc.ExitCode -ne 0) {
        Get-Content (Join-Path $dir 'client.err')
        throw "SDK download failed (exit=$($targetProc.ExitCode))"
      }
      $bridgeIn.WriteByte(68)
      $bridgeIn.Flush()
    }
    if ($relay) {
      $source=[Net.IPEndPoint]::new([Net.IPAddress]::Loopback,0)
      for ($index=0; $index -lt 8; $index++) {
        $request=$relay.Receive([ref]$source)
        if ($index -eq 0) { $relay.Connect($source) }
        if ($request.Length -lt 56 -or $request.Length -gt 1472) {throw 'invalid encrypted request size'}
        $bridgeIn.WriteByte([byte]($request.Length -shr 8))
        $bridgeIn.WriteByte([byte]($request.Length -band 255))
        $bridgeIn.Write($request,0,$request.Length)
        $bridgeIn.Flush()
        $header=Read-BridgeBytes $bridgeOut 2
        $length=([int]$header[0] -shl 8) + [int]$header[1]
        if ($length -lt 56 -or $length -gt 1472) {throw 'invalid encrypted reply size'}
        $reply=Read-BridgeBytes $bridgeOut $length
        [void]$relay.Send($reply,$reply.Length)
        Write-Output "relay_packet=$index tx_bytes=$($request.Length) rx_bytes=$length"
      }
      $bridgeIn.WriteByte(128)
      $bridgeIn.WriteByte(0)
      $bridgeIn.Flush()
    }
  }
  if(!$sdk.WaitForExit(18000)){throw 'SDK stop timeout'}
  if($ready){
    $shutdownOutput=$sdk.StandardOutput.ReadToEnd()
    Write-Output $shutdownOutput
    $rejected=1
    if ($LinuxBridgePath) {$rejected=0}
    $expectedCounters="created=2 closed=2 post_accepted=8 rejected=$rejected workers_after_free=0"
    if ($Download) {
      $expectedCounters='created=1 closed=1 post_accepted=([0-9]+) rejected=[0-9]+ workers_after_free=0'
      $counters=[regex]::Match($shutdownOutput,$expectedCounters)
      if (!$counters.Success -or [int]$counters.Groups[1].Value -lt 3072) {throw 'SDK download post count differs'}
    }
    if($shutdownOutput -notmatch $expectedCounters -or
       $shutdownOutput -notmatch 'native_udp_module_released=1') {throw 'native UDP shutdown counters differ'}
  }
  $err.GetAwaiter().GetResult()
  if($targetProc.WaitForExit(1000)){ Get-Content (Join-Path $dir 'client.log'); Get-Content (Join-Path $dir 'client.err'); Write-Output "client_exit=$($targetProc.ExitCode)" }
  if ($Download -and (!$echoProc.WaitForExit(4000) -or $echoProc.ExitCode -ne 0)) {throw 'baseline server failed'}
  $peerOutput=Get-Content (Join-Path $dir 'echo.log') -Raw
  Write-Output $peerOutput
  if ($LinuxBridgePath) {
    if (!$Download -and $peerOutput -notmatch 'direct_control_requests=1') {throw 'direct control did not reach direct echo'}
    if (!$bridge.WaitForExit(6000)) {throw 'Linux bridge cleanup timeout'}
    $linuxOutput=$bridgeErrors.GetAwaiter().GetResult()
    Write-Output $linuxOutput
    Write-Output "bridge_exit=$($bridge.ExitCode)"
    if ($bridge.ExitCode -ne 0 -or $linuxOutput -notmatch 'bridge_stage=tun_cleanup') {throw 'Linux evidence missing'}
    if ($Download) {
      if ($linuxOutput -notmatch 'host_only_download' -or
        ([regex]::Matches($linuxOutput,'download_target=tun round=[1-3] unique=1024')).Count -ne 3 -or
        ([regex]::Matches($peerOutput,'download_target=direct round=[1-3] unique=1024')).Count -ne 3) {throw 'download path evidence missing'}
    } else {
      if ($linuxOutput -notmatch 'native_tun_echo=8') {throw 'TUN echo evidence missing'}
      if ($DirectUdp -and $linuxOutput -notmatch 'host_only_capture_packets=16') {throw 'Host-Only capture evidence missing'}
    }
  } elseif($peerOutput -notmatch 'late_old_port_sent=1 rebound_virtual_port_changed=1') {throw 'late reply was not sent'}
  Get-Content (Join-Path $dir 'echo.err')
  Write-Output "sdk_exit=$($sdk.ExitCode)"
  if(!$ready -or $sdk.ExitCode -ne 0 -or !$targetProc.HasExited -or $targetProc.ExitCode -ne 0){throw 'native UDP client or SDK failed'}
} finally {
  if ($relay) {$relay.Dispose()}
  if ($bridge -and !$bridge.HasExited) {
    if (!$bridge.WaitForExit(5000)) {$bridge.Kill(); [void]$bridge.WaitForExit(2000)}
  }
  if ($bridge -and $bridgeErrors.IsCompleted -and !$linuxOutput) {Write-Output $bridgeErrors.GetAwaiter().GetResult()}
  if($targetProc -and !$targetProc.HasExited){$targetProc.Kill();$targetProc.WaitForExit(2000)|Out-Null}
  if($sdk -and !$sdk.HasExited){$sdk.WaitForExit(5000)|Out-Null}
  if($echoProc -and !$echoProc.HasExited){$echoProc.WaitForExit(5000)|Out-Null}
  if ($Download) {
    foreach ($prefix in @('sdk-file','direct-file')) {
      foreach ($round in 1..3) {
        $path=Join-Path $dir "$prefix-$round.bin"
        if (Test-Path -LiteralPath $path) {Remove-Item -LiteralPath $path}
      }
    }
    if (Test-Path -LiteralPath $gate) {Remove-Item -LiteralPath $gate}
  }
}
