# Windows x64 编译、打包与启动

本文记录 Windows 开发验证客户端的现有流程。首次使用先准备构建输入，再选择隔离打包或桌面打包，最后配置控制面并启动。已有完整开发包可直接从第 4 节开始。

## 1. 准备环境与构建输入

除标注 Git Bash 的命令外，均在仓库根目录用 PowerShell 执行。安装 Git for Windows、Rustup、Visual Studio C++ x64 构建工具和 Windows SDK。工具链由 [rust-toolchain.toml](../rust-toolchain.toml) 固定。

```powershell
Set-Location D:\code\lbsprivate\client-rust
rustup toolchain install 1.97.1-x86_64-pc-windows-msvc --profile minimal --component rustfmt,clippy
rustc -vV
cargo -V
```

确认 Rust 版本为 `1.97.1`，host 为 `x86_64-pc-windows-msvc`。按测试环境的授权流程取得以下文件，路径相对仓库根目录。

| 文件 | 当前用途 |
|---|---|
| `vpn-config/ca/ca.pem` | 控制面 HTTPS 信任根 |
| `vpn-config/sdk/sdk-identity.pem` | SDK 双向 TLS 客户端证书和私钥 |
| `vpn-config/vpn-keys/udp32.bin` | UDP 原始二进制密钥，必须恰好 32 字节 |

[控制面客户端](../crates/app/client/src/control_plane.rs)嵌入前两个文件，[UDP 客户端](../crates/app/client/src/native_udp.rs)通过 `include_bytes!` 直接嵌入第三个文件。密钥缺失或长度不符时编译失败。无需转换 Base64，构建不会读取旧副本。换钥后重新执行 Cargo 构建或 `./cp.sh`，部署新程序并重启才会使用新密钥。运行时无需携带 `vpn-config` 目录。

编译前可只检查密钥长度。不要输出内容或将配给目录、构建缓存及开发包提交到 Git 或公开分发。

```powershell
$key = Get-Item -LiteralPath 'vpn-config\vpn-keys\udp32.bin' -ErrorAction Stop
if ($key.PSIsContainer -or $key.Length -ne 32) { throw 'UDP key must be 32 bytes' }
```

## 2. 编译与验证

```powershell
cargo build --locked --release --package simple-vpn-client --bins --target x86_64-pc-windows-msvc --target-dir target
if ($LASTEXITCODE -ne 0) { throw 'Release build failed' }
```

显式指定目标时，两个程序位于 `target\x86_64-pc-windows-msvc\release\`。在相同 x64 MSVC 主机上省略 `--target` 时，默认目录为 `target\release\`。打包时从同一个构建目录取两个程序，避免混用旧文件。

仓库统一验证入口会执行文档、夹具、脚本自测、格式、Release Clippy、测试和构建。单独编译成功只说明该构建命令通过。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/verify.ps1
if ($LASTEXITCODE -ne 0) { throw 'Verification failed' }
```

## 3. 打包开发客户端

两种方式都使用相邻仓库 `client-cpp` 中 NetFilter Demo 1.7.6.4 的 x64 文件。驱动仅限授权开发验证。原生入口会校验 DLL 和 SYS 的[固定 SHA-256](../crates/app/client/src/native_udp.rs)。核对文件来源和驱动签名，校验失败时停止加载。

### 方式 A · 新建隔离目录

在 PowerShell 中执行，保留桌面已有程序和配置。以下命令使用第 2 节显式指定目标的产物。

```powershell
$ErrorActionPreference = 'Stop'
$build = 'target\x86_64-pc-windows-msvc\release'
$wfp = '..\client-cpp\nfsdk-demo-1.7.6.4\nfsdk\wfp\bin'
$package = (New-Item -ItemType Directory -Path 'target\local-sdk').FullName
Copy-Item -LiteralPath "$build\sdk-client.exe","$build\simple-vpn-client.exe","$wfp\release_c_api\x64\nfapi.dll","$wfp\driver\x64\netfilter2.sys" -Destination $package
Get-FileHash -Algorithm SHA256 -Path "$package\*.exe","$package\*.dll","$package\*.sys"
Get-AuthenticodeSignature -FilePath "$package\netfilter2.sys" | Select-Object Status,SignerCertificate
```

若目录已存在，另选新目录。按第 4 节补齐配置。运行包共五个文件。

| 文件 | 作用 |
|---|---|
| `sdk-client.exe` | GUI 启动器 |
| `simple-vpn-client.exe` | 主程序，负责登录、签票、隧道、驱动和转发 |
| `nfapi.dll` | x64 C API |
| `netfilter2.sys` | x64 WFP 测试驱动 |
| `sdk-client.json` | 运行时控制面及可选路径、DNS 配置 |

### 方式 B · 使用现有桌面脚本

先退出目标目录中正在运行的客户端，确认可以覆盖该目录的程序和驱动文件。在仓库根目录用 Git Bash 执行。

```bash
bash ./cp.sh
```

[cp.sh](../cp.sh) 会自行编译并复制四个二进制文件到固定路径 `C:\Users\admin\Desktop\rustclient`，并创建或更新当前用户桌面的 `sdk-client.lnk`。脚本依赖 `cygpath` 和 Windows PowerShell。首次生成的配置中 `control_plane` 为空，启动前须填写。已有配置会保留控制面地址，并移除恰好指向包内默认文件的绝对路径字段。切换测试环境时先核对原地址。

## 4. 配置控制面

在主程序同目录保存 UTF-8 无 BOM 的 `sdk-client.json`。以下为本机测试环境示例。

```json
{
  "control_plane": "https://control-dev.test:19889",
  "dns_upstream": "8.8.8.8:53"
}
```

地址在启动时读取，变更后重启客户端。测试域名 `control-dev.test` 应解析到 `192.168.56.103`，TLS 按证书中的域名校验。可用 `[Net.Dns]::GetHostAddresses('control-dev.test')` 核对。不要关闭证书校验。换环境时同时核对 CA、客户端身份和 UDP 密钥。

`dns_upstream` 可省略，默认值如上。`nfapi_dll` 和 `driver_sys` 默认使用主程序目录内的文件，相对路径也从该目录解析。游戏、区服及代理规则由控制面提供，VPN 节点由签票结果决定。配置中无需填写密码、令牌或节点地址。

## 5. 启动、检查和停止

1. 在获授权的 Windows 测试机上双击包内 `sdk-client.exe` 或方式 B 生成的桌面快捷方式。启动器通过内嵌清单请求管理员权限。核对路径后按 Windows 提示确认 UAC，取消时不会启动客户端。已提权的环境可能不再弹窗。一次只启动一个加速会话。
2. 登录或等待本地登录恢复，选择游戏与区服，例如 `testgame` 和 `testhk`。点击“开始加速”，等待驱动和转发就绪后再启动目标程序，创建新连接。
3. 联调时按当前云端规则核对进程文件名、协议和目标。可分别启动 `lbsudpclient.exe` 与 `lbstcpclient.exe`。两者是独立测试工具，不随 SDK 打包。用应用回包和第 6 节的隧道计数增量交叉验证。
4. 停止测试流量，点击“停止加速”，等待“已停止加速”后退出。用 `sc.exe query netfilter2` 对比启动前后状态。若启动前服务不存在，正常清理后应返回 1060。预存的同哈希驱动文件可保留。发现异常时保留诊断，不要手动删除预存服务或文件。

[启动器](../crates/app/client/src/gui_launcher.rs) 调用同目录主程序。直接运行主程序不会请求提权。需要查看控制台输出时，在管理员 PowerShell 中进入包目录执行以下命令。

```powershell
.\simple-vpn-client.exe --status-pipe --gui
```

如果窗口提示“驱动注册权限不足”，请退出当前实例，通过 `sdk-client.exe` 重新启动。SDK 在申请节点票据前检查服务创建权限。若已授权仍被拒绝，核对本机服务管理策略。若日志显示驱动注册失败、已有服务或驱动文件冲突，检查包内文件签名、版本和 `logs/driver-checklist.log`。不要关闭 UAC 或删除未知来源的驱动。

### 控制面请求失败怎么查

保持客户端运行，在 [18080 运维台](http://127.0.0.1:18080/) 打开「控制面诊断」，勾选「只看失败」。先按本机时间和接口找到请求，再对照 HTTP 状态、业务码与参数。比如游戏级规则查询应只有 game。如果旧版本还发了 area，记录中会同时出现这两个参数。400 bad_request 本身只能说明请求无效，具体原因需要对照接口约定或由服务端确认。

「导出诊断 JSON」会重新读取一次已认证的 /api/status，保存当前进程最近 128 条控制面记录，包含筛选隐藏的成功请求，文件上限 1 MiB。文件不包含流量、请求正文、账号、令牌或证书。不会自动上传。服务端请求 ID 与本地 ID 不同时显示两行，排查时先用服务端 ID 关联。客户端重启前的记录可在资源管理器打开以下目录查找。

~~~text
%LOCALAPPDATA%\SimpleVpnClient\logs
~~~

control.jsonl 为当前文件，control.1.jsonl 为上一份，每份最多 1 MiB。每行一个 JSON 对象。at_unix_ms 是请求开始的 Unix 毫秒时间，elapsed_ms 是完成耗时。阶段为 login、games、areas、game_rules、sessions、heartbeat。结果为 ok、http_error、invalid_response、timeout、tls 或 transport。没有取得 HTTP 响应时状态为空。未知业务码显示 http_failure，未识别的服务端自由文本不导出。网页每约 1.5 秒刷新，evicted_total 和 write_errors_total 分别为本次进程淘汰条数和文件写入失败次数。未发出请求的本地配置错误仍以启动提示为准。

### Web 连接与流量

GitHub Actions 在一次性 Windows runner 中生成仅供本次验证的证书、测试身份和 UDP 密钥，再执行同一验证脚本。这些材料无法用于登录实际控制面，CI 不上传本机构建输入或可执行文件。

可选构建输入 `vpn-config/sdk/ops-password.txt` 用于配给本机运维台口令，单行 1–256 个可见 ASCII 字符，文件由 Git 忽略。配给后口令会嵌入本机可执行文件，请按敏感制品保管，不要上传。未配给时，每次启动生成新的随机访问令牌，使用客户端「工具」中的 `ops` 获取本次访问地址。不要转发含令牌的链接。

启动桌面客户端后，在本机打开 [SDK 运维台](http://127.0.0.1:18080/)，输入本机运维密码，在“连接列表”筛选“代理”。地址使用 IPv4 回环，避免 `localhost` 解析到同端口的其他 IPv6 服务。若端口已被占用，先核对监听进程，切勿向其他服务输入密码。也可在客户端“工具”中发送 `ops`，按提示使用运维账号打开临时端口。

## 6. 命令行联调与只读状态

自动化入口格式为 `simple-vpn-client.exe --status-pipe --connect <配置文件> <游戏> <区服> <目标程序完整路径>`。该入口校验目标程序路径，测试工具由调用方启动。配置文件可独立指定。调用方须重定向标准输入为管道，启动后 5 秒内依次写入用户名和密码。每个字段为两字节大端长度和对应 UTF-8 字节，长度为 1 至 4096 字节。普通交互式文本输入无法满足该协议。凭据仅在内存中传递。参见[连接入口](../crates/app/client/src/gui.rs)和[管道读取实现](../crates/app/client/src/control_plane.rs)。

等待 `native_udp_ready=1` 后再启动目标流量。结束时向独立进程组发送 Ctrl+Break，等待 SDK 退出并核对清理结果。需要查询时，在仓库根目录另开同一用户、同等权限的 PowerShell。

```powershell
cargo build --locked --release -p simple-vpn-client --example managed-udp-probe
if ($LASTEXITCODE -ne 0) { throw 'Status probe build failed' }
Get-Process -Name simple-vpn-client | Select-Object Id,Path
[int]$sdkProcessId = Read-Host '输入本次 simple-vpn-client 的 PID'
& .\target\release\examples\managed-udp-probe.exe --status $sdkProcessId
```

选择主程序 PID，避开启动器及其他实例。查看 `state.driver` 和 `state.worker` 是否为 `ready`。对比流量前后的 `metrics.tunnel_packets_sent_total`、`metrics.tunnel_replies_delivered_total`（UDP）以及 `metrics.tunnel_tcp_replies_delivered_total`（TCP）。TCP 退出汇总中的 `managed_tcp_proxy` 表示代理连接数。TCP 报文计数和应用消息数可能不同。退出时核对 `workers_after_free=0`、`native_udp_module_released=1` 和驱动清理清单。
