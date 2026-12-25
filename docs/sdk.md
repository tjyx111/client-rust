# Windows SDK 控制面联调指南

2026-12-24 UTC · 开发环境 · vpn-control-plane 0.1.16 · UDP 协议 0.3

当前可以验证 mTLS、登录、心跳、游戏区服和规则。服务端还没有启用 udp_ticket，线路返回空数组，申请连接票据返回 503。Windows 端可先跑到规则校验，等签票启用后再验证隧道。

## 环境与账号

| 项目 | 当前值 |
|---|---|
| 控制面 | https://control-dev.test:19889 ，连接地址 192.168.56.103 |
| 测试账号 | sdktest |
| 会员截止 | 2027-01-21 02:58:13 UTC，即北京时间 2027-01-21 10:58:13 |
| 游戏与开放区服 | cs2 / west |
| 规则 | 游戏级，使用 rule_version，样例包含 7 条 |
| 节点 | lbsserver，UDP 192.168.75.225:19083 |

会员按开通时间加 30 天设置。到期后会员接口拒绝访问，账号仍可登录。expires_at 是登录时返回的 Unix 秒时间戳。控制面可续期，SDK 启动时用缓存令牌请求 GET /v1/games，确认目录有效后恢复登录。401 session_invalid 清除缓存并要求重新登录。其他 401、断网或 503 保留缓存，可点击登录重试。测试密码单独保存在 Linux 的 repository vpn-config/windows-client/sdktest.password，由授权测试人员私下读取。不要把密码、私钥、登录令牌或票据放入日志、代码或截图。

## Windows 快速检查

从 Linux 的 repository vpn-config 安全取得下列三个文件，放在 Windows 当前用户专用目录 repository vpn-config，保留文件名。脚本只依赖 Python 3.10+ 标准库。

- ca/ca.pem
- windows-client/windows-client.cert.pem
- windows-client/windows-client.key.pem

如果实际 SDK 使用 Windows 证书存储，可使用 windows-client/windows-client.p12 和同目录的 windows-client.p12.password 导入当前用户个人证书区，并让 SDK 信任 ca.pem。脚本使用 PEM 文件。无需管理员证书。

将 sdk_check.py 放在 repository root，打开 PowerShell 执行以下命令。脚本交互读取密码，直接连接指定 IP，并以 control-dev.test 做 SNI 和证书校验。无需修改 hosts。

~~~powershell
Set-Location repository root
Test-NetConnection 192.168.56.103 -Port 19889
py -3 .\sdk_check.py --cert-dir .\certs
~~~

如果 TCP 检查失败，暂停并记录网络环境与结果。脚本只发送一次 SDK 心跳，使用已有账号登录。规则检查输出版本号与条数。Windows SDK 需要独立验证。

使用实际 SDK 时，将控制面 URL 设置为 https://control-dev.test:19889 。如果 DNS 没有记录，以管理员权限在 C:\Windows\System32\drivers\etc\hosts 增加以下映射，避免重复或冲突。

~~~text
192.168.56.103 control-dev.test
~~~

服务端证书只包含该 DNS 名称。启用 TLS 1.3 双向认证，给开发地址配置代理直连。移动到 UDP 测试阶段时，还需确认 Windows 能路由到 192.168.75.225。TCP 19889 成功不能证明 UDP 19083 可达。

## SDK 请求合同

所有请求带客户端证书。POST 使用 Content-Type: application/json。登录后请求加 Authorization: Bearer <access_token>。测试账号已经创建，跳过注册。

| 顺序 | 方法与路径 | 请求体或要求 | 成功结果 |
|---|---|---|---|
| 1 | GET /healthz | 无令牌 | 200，status=ok 和版本 |
| 可选 | POST /v1/register | 与登录同格式，使用新用户名 | 201，返回 username，重名 409，新账号无会员 |
| 2 | POST /v1/login | {"username":"sdktest","password":"<私下取得的密码>"} | 200，保存 access_token、expires_at |
| 3 | POST /v1/sdk/heartbeat | {"role":"sdk","session_id":string|null} | 204，无响应体 |
| 4 | GET /v1/games | 有效登录即可，下一页用 ?after=上页的next_after | 200，games 数组和 next_after，每页最多 32 项 |
| 5 | GET /v1/areas?game=cs2 | 有效会员 | 200，areas 数组 |
| 6 | GET /v1/lines?game=cs2&area=west | 有效会员 | 200，lines 数组，候选项含 node_id、label |
| 7 | GET /v1/game-rules?game=cs2 | 有效会员 | 200，校验 schema_version=1、game、rule_version（非负整数，u64）、rules。revision 可选。所有区服共享 |
| 8 | POST /v1/sessions | 有效会员，另带 VPN-Wire-Version: 0.3、Idempotency-Key、X-Request-Id | 201，返回 node_id、node_endpoint、peer_ip、token、session_id |

登录后立即首报，之后每 10 秒心跳一次，未加速时 session_id 为 null。HTTP 204 继续使用原令牌。年龄达到 30 秒视为离线。心跳每会话 60 秒最多 12 次，四类目录查询每会话 60 秒合计 120 次。遇到 429 按 Retry-After 等待。401 检查控制面业务码，403 检查会员或区服授权，400 检查字段及版本，规则 404 检查是否发布。不要对签票超时做无条件重试。

本次实际回读的主要字段如下。

~~~json
{"games":[{"game":"cs2","label":"cs2"}],"next_after":null}
~~~
~~~json
{"areas":[{"area":"west","label":"west"}]}
~~~
~~~json
{"lines":[]}
~~~

规则只用于 cs2.exe 的隔离分流测试。direct.cs2.test、block.cs2.test、proxy.cs2.test 分别验证 DNS 直连、拦截、代理，代理解析器为 192.0.2.2:5353。TCP 和 UDP 各有两条规则，192.168.56.103:29473 直连，192.0.2.2:29473 代理。样例地址需要对应测试服务，本次未启动或验证这些目标。规则按顺序首条命中，未匹配默认直连。

## 签票和数据面复测

控制面启用与节点配套的签票材料后，先查线路，再执行以下命令。此命令会实际申请一张票。

~~~powershell
py -3 .\sdk_check.py --cert-dir .\certs --issue
~~~

~~~http
POST /v1/sessions HTTP/1.1
Host: control-dev.test:19889
Content-Type: application/json
Authorization: Bearer <access_token>
VPN-Wire-Version: 0.3

{"game":"cs2","area":"west"}
~~~

本地账号请求只提交 game 和 area，不传 node。版本头必须恰好出现一次。成功后用 node_endpoint 作为 UDP 目标，peer_ip 作为虚拟地址。session_id 是非零 u64 的规范十进制字符串。token 是标准 Base64 编码的不透明票据，SDK 只检查非空、规范编码和报文容量，将原文本写入 AUTH。SDK 不拆分、不解密、不检查票据内部块长。票据内容、SID 绑定与期限由节点校验。登录 access_token 只用于控制面。

## 本次实测边界

Linux 本机使用 Windows 客户端 PEM 身份访问运行中的服务。健康检查、登录、游戏、区服、线路和规则均返回 200，心跳 204。管理员采样确认在线账号 1、就绪节点 1、可分配节点 0。线路为空，实际签票返回 503，带 --issue 时脚本会以非零状态退出。未测试 Windows 网络、正式 SDK 运行、UDP 隧道或真实游戏流量。


## 18080 自定义规则

启动加速后，点选已识别进程的 TCP 或 UDP 连接，点击「添加代理规则」，或右键选择阻断、代理、直连。页面切到「游戏规则」并预填进程名。选择 TCP 或 UDP，按需填写目标 IPv4、目标端口、域名后缀。全部留空时匹配该进程所选协议的所有可加速目标，多项同时填写时须全部满足。域名后缀填写 example.com 可匹配本域和子域，依赖 SDK 观测到的 DNS 解析缓存。直接使用 IP、加密 DNS 或缓存过期时可能无法关联。回环、UDP 53 和隧道自身不适用。

选择首部或尾部，点击「加入草稿」，核对顺序后点击「保存全部规则」。首部优先于线上规则，尾部只在没有线上匹配时生效。已有连接不会改判。用 curl.exe 验证时重新运行命令建立新连接。命中数在重新加载或保存后重置。旧版 remote 端点仍精确匹配，编辑时拆为目标 IPv4 与端口。

「未记录事件」统计当前会话写入竞争、4096 条记录已满或更新时找不到连接所导致的观测缺失次数。该计数不能用来推断网络丢包。「未知进程连接」按未能识别进程名的连接记录条数统计。可搜索“未知进程”查看记录。

按控制面、账号和游戏保存到 %LOCALAPPDATA%/SimpleVpnClient/rules。不同区服共享同一份配置。启动时读取本地表，仍在线检查游戏版本，同版或降版沿用本地表，更高版本校验通过后整表替换。保存失败请核对提示，超时后先刷新确认是否写入。其他页面已修改时，放弃旧草稿后重新编辑。
