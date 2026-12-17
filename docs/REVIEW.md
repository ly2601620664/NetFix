# NetFix v1.1.0 审查报告

- 审查时间：2026-12-17 01:12–01:26（+08:00）
- 审查范围：`NetFix.ps1`（1.1.0 引擎）、`src\NetFixUI.cs`、`src\app.manifest`、`build.ps1`、`NetFix.bat`、`NetFix-Diag.bat`、`README.md`、`tests\regress.ps1`、`release\`
- 审查环境：Windows（zh-CN，OEM 936），2560×1440 @150% DPI，**非管理员**会话（管理员路径只做代码审阅，未实际提权），Windows PowerShell 5.1 + pwsh 7，系统 `csc.exe` v4.0.30319
- 方式：只读审阅 + 实测（回归脚本、CreateProcess 启动客户端两次、DPI-aware PrintWindow 抓图 + 像素统计、release 校验、伪梯子进程/参数透传复现）。未改动任何源码。

## 总评：FAIL（2 项严重必须修复，其余为一般 / 建议）

核心链路（启动 → 提权降级 → 释放引擎 → 自动诊断 → 演练修复 → 结果渲染）在本机实测可用，代码质量、PS 5.1 兼容、DPI、JSON、release 打包均通过；但两处会直接影响目标用户的功能性问题必须先修：

| # | 严重问题 | 影响 |
|---|---|---|
| S1 | 梯子检测把常驻后台服务（本机 `clash-verge-service`，Clash Verge 服务模式默认安装）当作"梯子仍在运行" | Clash Verge 用户退出梯子后 `-DisableTun` 永远被跳过，提示"请先退出梯子"——核心场景（TUN 残留）无法修复 |
| S2 | `NetFix.bat` 提权重启时把 `\"` 字面透传给批处理 | `-Restore "C:\Users\John Doe\...\backup-x"` 这类带引号路径回滚失败（提示"备份不存在"），安全网失效；README 的"原样透传"声明不成立 |

实测通过项（证据见第 C 节）：
- 回归脚本 5.1：**64 PASS / 0 FAIL**（15.9 s）
- 客户端两次启动：hwnd ≈220 ms 出现、引擎 3.1–3.3 s 退出码 0、stderr 长度 0、窗口 Responding=True、进程正常 Kill
- 抓图（1492×1106 物理像素）：日志底 `0F1115`、表头 `262A33`、按钮蓝 `3B82F6`（x231–408, y976–1033）、状态卡 `1E2128`、琥珀按钮 `F59E0B`、进度条绿 `22C55E` 全部出现，底部 180 px 条带内三颗按钮 / 进度条 / 文字均在窗口内（无裁切）
- 150% DPI：`dpiK=1.50`，底板四行 45/75/15/36 px（=30/50/10/24 逻辑值），`bottomH=171`，`min=1290×840`
- `NetFix.ps1` UTF-8 BOM（EF BB BF）完好；`engine\netfix-*.json` 回退路径工作正常
- release：zip 恰好 5 文件；`SHA256SUMS.txt` = `af4be521…2acb4` 与实际一致；包内 5 个文件与仓库逐一 SHA256 相同；exe 内嵌资源 `NetFix.ps1`（49 766 B，含 BOM）与磁盘字节一致
- bat 文件：CRLF、纯 ASCII

---

## 一、严重（必须修）

### S1 梯子运行检测把后台服务进程误判为"梯子正在运行"

- 位置：`NetFix.ps1` 第 68 行 `$script:LadderProcessPattern`；第 190–194 行 `Get-LadderProcesses`；第 208–220 行 `Get-LadderState`（`Running = ($reasons.Count -gt 0)`）；消费点第 329–333 行（诊断 WARN）、第 536–540 行（`-DisableTun` 跳过）。
- 现象：只要存在名字匹配 `clash|verge|...` 的进程即判定梯子在跑。Clash Verge 的**服务模式**（TUN 必需，新版默认安装）会常驻 `clash-verge-service.exe`（Session 0，`clash_verge_service` 服务 Running），用户退出 Clash Verge 界面后它仍在。结果：
  1. 诊断表永远出现黄色 WARN「梯子进程/端口：梯子进程 clash-verge-service」；
  2. `$lad.Running = $true` → `-DisableTun` 走「跳过(梯子运行中)…请先退出梯子」分支，用户按提示操作后仍被跳过，TUN 残留永远清不掉。
- 复现 / 证据（本机，Clash Verge 界面已退出、7890 等端口无监听）：
  ```
  Get-Process: clash-verge-service (PID 5440, Session 0)   Get-Service: clash_verge_service Running
  Get-NetTCPConnection 7890/7891/7897/9090/... → 无
  引擎 -Diag 输出：梯子进程/端口: WARN / 梯子进程 clash-verge-service
                  [WARN] 检测到梯子仍在运行: 梯子进程 clash-verge-service —— 先退出梯子…
  ```
  另用复制 `ping.exe` 改名的 `clash.exe` 验证了检测路径本身有效（被正确识别），说明问题只在"哪些进程算梯子"的判定。
- 建议修法：
  1. `Get-LadderProcesses` 排除服务进程：`Where-Object { $_.SessionId -ne 0 -and $_.ProcessName -notmatch '(?i)(-service|service|svc)$' }`；服务模式下真正在跑的内核由「梯子端口」/「系统代理存活」两条信号覆盖（服务内核一定在监听）。
  2. 诊断里对"仅发现后台服务"的情况给 INFO 而非 WARN：「发现梯子后台服务 clash-verge-service（常驻，不代表梯子在用）」。
  3. `Get-LadderState` 的 `Running` 只由「存活代理端口 / 梯子监听端口 / 非服务梯子进程」决定。
  4. 回归新增用例：启动一个名为 `clash-verge-service.exe` 的用户态假进程，断言 `梯子进程/端口` 不是 WARN、`-DryRun -DisableTun` 不出现「跳过(梯子运行中)」。

### S2 `NetFix.bat` 提权重启时参数中的引号被破坏，带引号路径的 `-Restore` 失效

- 位置：`NetFix.bat` 第 34–41 行（`NETFIX_ARGS` 的 `"`→`\"`、`'`→`''` 替换与 `Start-Process -ArgumentList '%NETFIX_ARGS%'`）；README 第 15、54、157 行"原样透传所有参数"。
- 现象：单引号字符串里的 `\"` 在 PowerShell 中是**字面**反斜杠+引号，不是转义；它被原样拼进新进程命令行，批处理收到 `\"C:\Temp Dir\...\"`。随后 `:run` 执行 `powershell -File NetFix.ps1 -Restore \"C:\Temp Dir\...\"`，引擎拿到的路径带字面引号，`Test-Path` 为假 → `Restore-Backup` 输出「备份不存在」（第 660 行）。默认备份路径 `%LOCALAPPDATA%\NetFix\backup-…` 在用户名含空格时即触发（README 示例正是加引号写法）。未加引号的参数（`-Deep -DisableTun`）不受影响；已是管理员的控制台直接走 `:run` 也不受影响——但普通用户双击 bat 必走提权分支。
- 复现 / 证据（复刻第 32–38、41 行逻辑，去掉 `-Verb RunAs`，目标为回显 `%*` 的测试 bat）：
  ```
  ARGS=[-Restore \"C:\Temp Dir\backup-20260101-120000\" -Deep]
  ARG1=[-Restore]   ARG2=[\"C:\Temp Dir\backup-20260101-120000\"]   ARG3=[-Deep]
  ```
- 建议修法（已验证可行）：不在命令串里嵌用户参数，改用环境变量传给 PowerShell，命令串本身不含任何用户数据，无需任何转义：
  ```bat
  set "NETFIX_SELF=%~f0"
  set "NETFIX_ARGS=%*"
  if not defined NETFIX_ARGS goto elevate_noargs
  powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:NETFIX_SELF -ArgumentList $env:NETFIX_ARGS -Verb RunAs"
  ```
  验证输出：`ARGS=[-Restore "C:\Temp Dir\backup-20260101-120000" -Deep]`、`ARG2=["C:\Temp Dir\backup-20260101-120000"]`。README 第 82 行"末尾不要带反斜杠"的提醒可随之删除（`-File` 参数解析对 `"…\"` 仍敏感，属 PowerShell 行为，可保留一句说明）。

---

## 二、一般（建议本轮修复）

### G1 修复完成后界面仍显示"修复前"的诊断结果；步骤失败不在状态栏 / 弹窗体现

- 位置：`NetFixUI.cs` 第 744–760 行（`FillGrid(r); UpdateCards(r)`，`_status.Text = "完成…"`，MessageBox「修复完成」）；`NetFix.ps1` 第 762–770 行（Diagnose → Repair → Verify，JSON `Findings` 为修复前快照）。
- 现象：点「一键修复」后，表格 / 状态卡仍是修复前的红色"死代理 / 断网"；`3/3 验证` 结果只在日志里。若某步骤 `结果='失败'`，状态栏仍显示"完成"，弹窗仍为"修复完成"。
- 证据：`--autorun fix --dryrun` 轨迹 `RunMode end mode=fix code=0 rows=18`，18 行与纯诊断完全相同（同一份修复前 Findings）。
- 修法：修复结束后自动再跑一次 `-Diag`（不清日志，表格 / 卡片用第二次结果），或引擎在 `Invoke-Verify` 后重做诊断并输出 `FindingsAfter`；统计 `Actions` 中 `结果=='失败'` 数量，状态栏写「完成 · N 步失败」，弹窗标题 / 文案区分成功与部分失败。

### G2 标准用户以其他管理员凭据提权时，HKCU 相关操作落到管理员账户

- 位置：`NetFixUI.cs` 第 50–63 行（runas 重启）；`NetFix.ps1` 第 65、274、483–490、666 行（`HKCU:\…\Internet Settings` 读写 / `reg export` / 用户级环境变量 / `reg import`）。
- 现象：标准账户下 UAC 要求输入另一管理员账户密码时，提权实例以该管理员身份运行，`HKCU` 指向管理员的配置单元：真正登录用户的系统代理 / PAC / 代理环境变量不会被清理，备份与 `-Restore` 也作用于错误的账户，而界面显示"完成"。
- 修法：引擎启动时比较当前身份与交互会话用户（`explorer.exe` 所属 SID / `HKU\<SID>`），不一致时改用 `HKU\<登录用户SID>\Software\Microsoft\Windows\CurrentVersion\Internet Settings` 与 `HKU\<SID>\Environment`，或至少在界面顶部胶囊与日志给出醒目提示。README FAQ 补充说明。

### G3 `-Deep` 会重启全部活动物理网卡，远程会话断开且验证可能误报

- 位置：`NetFix.ps1` 第 614–622 行（对所有 Up 物理网卡 `Restart-NetAdapter`，仅 `Start-Sleep 4`）；第 641–655 行 `Invoke-Verify`；README 第 109 行未提示断网。
- 现象：通过远程桌面 / SSH 运行深度修复会直接断开会话；网卡重连 / DHCP 可能超过 4 秒，随后的 DNS / HTTP 验证会报「失败」，用户误以为修复无效。
- 修法：UI 在深度修复前弹确认（「将短暂断开所有网络连接，远程会话会中断」）；重载后限时（≤15 s）等待任一网卡 Up 且存在默认路由再执行 `Invoke-Verify`，超时时把验证结果标注为「网络恢复中，请稍后手动测试」。

### G4 代理环境变量、NRPT、portproxy 清理后无法回滚

- 位置：`NetFix.ps1` 第 483–492 行（删除 User/Machine 级 `HTTP_PROXY` 等）、第 527–531 行（`Remove-DnsClientNrptRule`、`netsh interface portproxy reset`）；`New-Backup` 第 267–289 行未备份这三类；`Restore-Backup` 第 657–724 行不恢复。README 第 128 行只提到路由表与 Winsock 目录不可还原。
- 现象：企业用户合法的 `HTTPS_PROXY`、NRPT 分流策略、portproxy 转发被清除且无备份。
- 修法：备份时写入 `env-proxy.json`（名 / 值 / 作用域）、`nrpt.xml`（`Export-Clixml`）、`portproxy.txt`（已是 dump）；`-Restore` 逐项恢复；或默认只清理指向 `127.0.0.1` / `localhost` / `198.18.x` 的代理变量。

### G5 引擎路径含单引号或参数末尾带反斜杠时命令行拼接出错

- 位置：`NetFixUI.cs` 第 224 行（`"& '" + Ps1 + "' "`）、第 716 行（`-JsonOut '" + tmp + "'"`）、第 88–93 行 `JoinArgs`（只对含空格参数加引号，不处理内嵌引号与末尾 `\`）、第 54 行（runas 重启复用 `JoinArgs`）。
- 现象：用户名含 `'`（如 `O'Brien`）时 `-Command` 字符串断裂，引擎解析错误、无法运行；`--engine "C:\dir\"` 经 runas 重启后 `\"` 吞掉引号导致后续参数错位。
- 修法：拼入 `-Command` 的路径把 `'` 替换为 `''`（`tests\regress.ps1` 第 51–54 行已有同样做法）；`JoinArgs` 改用 `build.ps1` 第 71–77 行 `Quote-Arg` 的转义规则。

### G6 非回环系统代理一律判为"存活"

- 位置：`NetFix.ps1` 第 182–189 行 `Test-ProxyAlive`（无 `127.0.0.1:端口` 时 `return $true`）；第 213、299 行。
- 现象：`ProxyServer=corp-proxy:8080` 时输出「指向存活端口…（梯子可能还在跑）」并令 `Ladder.Running=$true`，`-DisableTun` 被跳过，诊断文案与事实不符。
- 修法：对非回环代理做 800 ms `TcpClient` 连接测试，或标注为「非本机代理（未检测）」且不计入梯子运行证据。

### G7 `-Diag` 不带 `-SkipBackup` 时仍写备份目录和日志

- 位置：`NetFix.ps1` 第 758–770 行（`New-Backup` 在 `if($Diag)` 之前）、第 747–756 行（Start-Transcript）；README 第 61 行、`NetFix-Diag.bat` 第 17 行均称"只诊断，不改任何东西"。
- 证据：`-Diag -JsonOut … -BackupRoot <tmp>` 实际生成 `backup-20261217-012254\{Internet-Settings.reg,hosts.bak,dns.json,…}` 与 `logs\netfix-*.log`。
- 修法：`if(-not $Diag){ $bak = New-Backup }`；`-Diag` 的 JSON `BackupDir` 保持为空；README 改为"不改系统设置（仅写一份日志）"或同时跳过 Transcript。

---

## 三、建议

| # | 位置 | 内容 | 修法 |
|---|---|---|---|
| B1 | `src\app.manifest` 第 19 行 | `dpiAware=true` 为系统级 DPI 感知：窗口拖到不同 DPI 的副屏会被位图拉伸发糊，`_k` 取主屏 DPI | 可接受；若要清晰需 `PerMonitorV2` + `WM_DPICHANGED` 处理，或在 README 说明 |
| B2 | `NetFixUI.cs` 第 469–472、460 行 | `WorkingArea()` 用鼠标所在屏，`CenterToScreen()` 用窗口所在屏，多屏时尺寸与位置可能不一致 | 两者统一用 `Screen.FromHandle(Handle)` |
| B3 | `NetFix.ps1` 第 68 行 | `meta`、`kuai`、`warp` 等宽泛子串易误匹配无关进程 | 加词边界或限定为已知完整进程名 |
| B4 | `NetFix.ps1` 第 469–477 行 | 梯子在跑时仍会关闭系统代理（只靠日志提示） | 检测到梯子运行时 UI 二次确认「将关闭系统代理」 |
| B5 | `NetFix.ps1` 第 444 行 | `[IO.File]::ReadAllLines(hosts)` 无 try/catch，hosts 缺失时诊断在该处中断 | 包 try/catch，记 INFO |
| B6 | `NetFixUI.cs` 第 791 行 | 多块网卡时状态卡只取第一块 `DNS …` 的结果 | 汇总最差状态或显示网卡名 |
| B7 | README 第 119、127、109、88 行 | 备份清单漏 `winhttp.json`；回滚说明漏 WinHTTP；`-Deep` 漏 `int ipv6 reset`；`--noelevate`"只能诊断"实为仍执行 HKCU 代理 / 用户环境变量 / flushdns | 同步文案 |
| B8 | README FAQ | 未提 SmartScreen「Windows 已保护你的电脑」（exe 未签名，压缩包带 MOTW 首次运行必现） | 补一条 FAQ |
| B9 | `tests\regress.ps1` | 缺少：管理员路径（本环境非管理员无法覆盖）、Up TUN 网卡 + 梯子运行 + `-DisableTun` 的跳过分支、bat 参数透传用例、S1 的服务进程用例 | 补用例；bat 透传可用本文 S2 的回显 bat 方法自动化 |
| B10 | 仓库目录 | `tools\net-fix\` 下残留 `_shot_*.png`、`_new_*.png`、`_trace_*.log`、`_capture.ps1`、`engine\NetFix.ps1` 等测试产物（未进 release） | 加 `.gitignore` 或打包前清理 |

---

## C. 实测记录

### C1 回归脚本（`powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\regress.ps1`）

- 结果：**64 PASS / 0 FAIL，RESULT: PASS**，耗时 15 862 ms，运行身份非管理员。
- 覆盖：`-Diag` JSON 形状（18 条 Findings，Actions 为空数组）；`-DryRun` 零写操作（注册表代理 / WinHTTP 前后一致，未创建备份目录，Actions 全为"演练"）；`-Restore` 不存在目录（退出码 0，一条失败 Action）；`-Diag -Deep`；`Set-StrictMode Latest` 无未定义变量错误；`-Restore` 同值备份（注册表导入 OK，WinHTTP 标注"跳过(需管理员)"）；`-DryRun -Deep -ResetIpv6 -DisableTun`。
- 说明：审阅时曾怀疑 `Show-Banner` 第 263 行直接写 `$IsAdmin` 会在 StrictMode 2.0 下抛"未设置"错误，微测试确认裸作用域确实抛错，但脚本作用域里 `$script:IsAdmin` 就是 `IsAdmin`，函数内可解析到，回归第 5 组亦通过——**不是问题**。

### C2 客户端启动与抓图（CreateProcess，`UseShellExecute=false`）

启动参数与结果：

| 运行 | 参数 | hwnd | 引擎 | 退出码 / stderr | 窗口 |
|---|---|---|---|---|---|
| 1 | `--noelevate --dryrun --nomsg --trace "<log>"` | 220 ms | 3.15 s | 0 / 0 字符 | Responding=True |
| 2 | `--noelevate --dryrun --nomsg --autorun fix --trace "<log>"` | 213 ms | 3.31 s | 0 / 0 字符 | Responding=True |

引擎实际命令行（轨迹）：`-JsonOut '…\tools\net-fix\engine\netfix-<guid>.json' -Diag -SkipBackup -DryRun` / `… -DryRun -SkipBackup`（沙箱下 LOCALAPPDATA / TEMP 不可写，正确回退到 exe 同目录 `engine\`）。两次均在完成后 Kill，无残留进程。

抓图：`powershell.exe` 5.1 + `Add-Type -ReferencedAssemblies System.Drawing`，先 `SetProcessDPIAware()` 再 `PrintWindow(hwnd, hdc, 2)`（首轮未设 DPI 感知时 GetWindowRect 被虚拟化成 995×737，底部被裁掉，已作废重抓）。

| 颜色 | 含义 | 运行 1 像素数 / 范围 | 运行 2 像素数 / 范围 | 结论 |
|---|---|---|---|---|
| `0F1115` | 日志底 | 197 672（x833–1428, y371–912） | 111 010 | 出现 |
| `262A33` | 表头 | 33 902（主区顶部） | 33 902 | 出现 |
| `3B82F6` | 按钮蓝 | 9 739（含底部 9 537） | 9 537（x231–408, y976–1033） | 出现，位于底部 |
| `1E2128` | 状态卡 / 行底色 | 571 249 | 571 249 | 出现 |
| `F59E0B` | 深度修复按钮 | 13 833（底部 13 713） | 13 858 | 出现 |
| `22C55E` | 进度条（完成）/ OK 行 | 14 185 | 13 085 | 出现 |
| `3A2E16` | WARN 行 | 30 610（y419–462） | 30 610 | 出现（"运行权限 非管理员"） |
| `3A1D1F` | FAIL 行 | 0 | 0 | 本机无 FAIL 项，正常 |

截图：[_review_shot.png](C:\Users\ASUS\Desktop\cc-project\tools\net-fix\docs\_review_shot.png)（诊断）、[_review_shot_fix.png](C:\Users\ASUS\Desktop\cc-project\tools\net-fix\docs\_review_shot_fix.png)（`--autorun fix --dryrun`）。

### C3 release 校验

- `release\NetFix-v1.1.0-win-x64.zip`：69 311 B，条目恰为 `NetFix.exe / NetFix.ps1 / NetFix.bat / NetFix-Diag.bat / README.md` 5 个。
- `SHA256SUMS.txt`：`af4be521e07ede79c36653f21fcd1978d1df1c63b93046ac18ccacb48232acb4 *NetFix-v1.1.0-win-x64.zip`，与 `Get-FileHash` 实际值一致。
- 包内 5 个文件与仓库对应文件 SHA256 全部相同；exe 文件版本 1.1.0.0，晚于 `.cs`（01:10:58）与 `.ps1`（00:51:41）的修改时间（01:12:19）。
- `Assembly.GetManifestResourceStream("NetFix.ps1")` 读出 49 766 字节，与磁盘 `NetFix.ps1` 逐字节相同，均以 EF BB BF 开头。

### C4 其他实测

- 引擎以 UI 相同命令行（`[Console]::OutputEncoding=UTF8; & ps1 -Diag …`）运行：`[OK] WinHTTP 代理: 直接访问`——zh-CN 下 netsh 中文输出**无乱码**；`Start-Transcript` 在无窗口、重定向场景下成功写出日志（2 060 B）。
- 伪梯子进程（`ping.exe` 复制为 `clash.exe`）：引擎识别「梯子进程 clash」，证明检测链路有效（S1 是判定范围问题，不是检测失效）。
- bat 参数透传：现状失败（S2），环境变量方案验证通过。

---

## D. README 与体验路径对照

### D1 README ↔ `NetFix.ps1` param 块

| README 条目 | 引擎实际 | 结论 |
|---|---|---|
| 参数表 12 项（Diag / DryRun / Deep / DisableTun / ResetDns / ResetIpv6 / NoReload / Renew / SkipBackup / Restore / JsonOut / BackupRoot） | param 块恰为这 12 项 | 一致 |
| `-Diag` "只诊断，不改任何东西" | 仍创建备份目录 + 写日志（G7） | 不一致 |
| `-DryRun` 不写注册表 / DNS / 备份 / 日志 | 全部经 `Invoke-Step` / `Run` / `Set-RegVal` 早返回；回归实测零写 | 一致 |
| `-ResetDns` "所有网卡 DNS 改回自动" | 仅 Status=Up 且有 DNS 记录的网卡 | 基本一致 |
| DNS 响应 >1.2 s 才改 | `$lat -gt 1200` | 一致 |
| 覆盖路由只删"已断开网卡"上的 | 另含"本次刚禁用并确认 Down"的网卡 | 一致（更完整） |
| 备份目录内容清单 | 多出 `winhttp.json` | 漏项（B7） |
| 回滚"恢复系统代理注册表、hosts、各网卡 DNS" | 另恢复 WinHTTP | 漏项（B7） |
| `-Deep` 列 `winsock / int ip / tcp / ipv4 reset` | 另含 `int ipv6 reset` | 漏项（B7） |
| `--noelevate` "非管理员只能诊断" | 仍执行 HKCU 代理清理、用户级环境变量、flushdns | 措辞不准（B7） |
| `NetFix.bat` "原样透传所有参数（含引号、空格）" | 引号被 `\"` 破坏 | **不一致（S2）** |
| 调试参数 `--noelevate / --dryrun / --nomsg / --autorun / --selfshot / --trace / --engine` | `Program.Main` 全部实现 | 一致 |
| 修复流程 13 步 | 与 `Invoke-Repair` 顺序一致 | 一致 |

### D2 双击 `NetFix.exe` 的完整路径

1. asInvoker 启动 → 非管理员 → `runas` 重启自身（参数经 `JoinArgs` 透传，`--noelevate` 被剔除）→ UAC。
2. **点"是"**：提权实例释放引擎到 `%LOCALAPPDATA%\NetFix\engine\` → 窗口 → `Shown` 自动诊断 → 表格 / 卡片 / 日志 → 「一键修复」→ 备份 → 修复 → 验证 → 状态栏"完成"+ 弹窗。断点：
   - 标准用户输入他人凭据时 HKCU 错位，界面却显示完成（G2）；
   - 修复后表格 / 卡片仍为修复前红色状态，步骤失败无提示（G1）；
   - Clash Verge 服务常驻导致 `-DisableTun` 永远跳过（S1）；
   - 深度修复直接断网、无预警（G3）；
   - 首次运行 SmartScreen / 杀软提示未在 README 说明（B8）。
3. **点"否"**：不再退出，降级为非管理员继续；界面顶部胶囊显示"非管理员"，日志有琥珀色提示，需提权步骤标注"跳过(需管理员)"并在汇总列出——代码路径审阅与回归第 6 组均符合预期。
4. bat 入口：提权分支参数透传损坏（S2）；已是管理员的控制台直接运行不受影响。

---

## 必须修清单

1. **S1** `Get-LadderProcesses` 排除 Session 0 / `*-service` 进程，`Ladder.Running` 不再因常驻服务为真；补回归用例。
2. **S2** `NetFix.bat` 改为 `set "NETFIX_ARGS=%*"` + `$env:` 传参（删除 `\"` 替换）；补透传用例；同步 README。

建议同轮处理：G1（修复后重新诊断 + 失败步骤提示）、G3（深度修复前确认 + 验证前等待网络恢复）、G7（`-Diag` 不备份）。

---

## 复核（v1.2.0 定稿，2026-12-17 01:40–01:45）

复核环境同上（非管理员会话、zh-CN、150% DPI）。定稿产物：`NetFix.exe` 397 312 B（文件版本 1.2.0.0，01:39:17，晚于 `NetFixUI.cs` 01:35:55 与 `NetFix.ps1` 01:38:24）；`NetFix.ps1` 62 175 B，BOM `EF BB BF` 完好；exe 内嵌资源 `NetFix.ps1` 与磁盘逐字节一致（`SequenceEqual=True`，62 175 B）。

### 闭环状态

| 项 | 状态 | 证据 |
|---|---|---|
| **S1** 梯子检测误判后台服务 | **闭环** | 代码：`Get-LadderProcessHits`（第 223–238 行）排除 `SessionId=0` 与名称含 `service` / 以 `svc` 结尾的进程；`Test-LadderRunning`（第 257–264 行）只看存活代理 / 非服务进程 / 监听端口；诊断分支第 430–433 行对"仅后台服务"记 `OK`。实测（本机仅 `clash-verge-service` 常驻、无梯子端口）：`-Diag` 输出 `[INFO] 发现梯子后台服务 clash-verge-service（常驻服务进程，不代表梯子正在使用，不计为运行）`，JSON `梯子进程/端口 | OK | 仅后台服务 clash-verge-service`；`-DryRun -DisableTun -SkipBackup` 的 Actions 为 `关闭系统代理=演练; WinHTTP 代理重置=演练; 刷新 DNS 缓存=演练; 重启网络服务=演练`，**无**「跳过(梯子运行中)」；复制 `ping.exe` 为 `clash.exe` 的用户态假进程仍触发 `WARN / 梯子进程 clash`。回归第 8 组单测（Session 0 的 clash-verge-service、`warp-svc` 不计入；仅后台服务时 `Running=false`）与集成用例「Diag 不因后台服务记 WARN」均 PASS。备注：该项状态为 `OK` 而非 `INFO`，日志行为 INFO，与复核要求"应为 INFO"措辞略有差异，功能上等价（表格绿色、不阻断），可按需改为 INFO。 |
| **S2** bat 提权透传 | **闭环** | `NetFix.bat` 第 36–43 行改为 `set "NETFIX_ARGS=%*"` + `$env:NETFIX_ARGS` 直达 `Start-Process`，命令串不含用户数据。往返测试（cmd.exe 真实 `%*` 路径，复刻第 36–40 行、仅去掉 `-Verb RunAs`）：`-Restore "C:\Users\John Doe\…\backup-20260101-120000" -Deep` → `ARG2=["C:\Users\John Doe\…\backup-20260101-120000"]`；`-Deep -DisableTun` → 原样；`-Restore "C:\Users\O'Brien\…"` → 原样；末尾反斜杠 `"…\backup-1\"` → `%*` 层原样（`-File` 解析层面 README 第 83 行仍提示避免，属 PowerShell 行为）。 |
| **G1** 修复后复检 + 状态分级 | **闭环** | 引擎第 927–938 行：修复后静默复检写入 `FindingsAfter`，并打印「修复后复检: FAIL n / WARN n（修复前 …）」；JSON 顶层新增 `FindingsAfter`（`-Diag` / `-Restore` / `-BackupOnly` 下为 `[]`，实测 Diag Count=0、DryRun Count=18）。UI 第 863–902 行：`FindingsAfter.Count>0` 时表格标题改「修复后复检结果」、日志写入「=== 修复后复检：OK n · WARN n · FAIL n ===」、表格与状态卡改用复检结果；`FailedSteps` / `SkippedSteps` 分级：失败 → 状态行红色「N 步失败，详见日志」+ 警告弹窗「部分步骤失败」，跳过 → 琥珀「N 步跳过」+「部分步骤跳过」，否则恢复灰色。实测 `--noelevate --dryrun --nomsg --autorun fix`：轨迹 `RunMode end mode=fix code=0 rows=18 after=18 failed=0 skipped=0 ms=3906`，引擎退出码 0、stderr 0，抓图 [\_review_shot_v12_fix.png](C:\Users\ASUS\Desktop\cc-project\tools\net-fix\docs\_review_shot_v12_fix.png)（1492×1106，布局与首轮一致，底部按钮 / 进度 / 文字完整，日志区出现蓝色复检行 `3B82F6` 延伸至 y890–912）。状态行的红 / 琥珀分支为代码审阅确认（演练模式下无失败 / 跳过步骤可触发，未实跑）。 |
| G2 他人凭据提权 HKCU 错位 | 部分（提示） | UI 新增 `CheckOtherAccount`（第 625–636 行，比对当前 SID 与同会话 `explorer.exe` 所属 SID），不一致时日志琥珀提示 + 状态行追加「以管理员账号 X 运行，系统代理属于该账号」；未改为按登录用户 HKU 操作，属可接受的提示方案。 |
| G3 `-Deep` 断网 / 验证误报 | 闭环（代码 + 单测） | `Test-RemoteSession`（第 290–295 行）命中 RDP 时跳过网卡重载并记 Action「跳过(RDP 会话)」（UI 会按跳过分级显示）；`Wait-NetworkReady`（第 297–309 行，4–15 s 等默认路由）后进入验证，超时置 `NetRecovering` 并在验证前提示"结果可能不准确"。README 第 110 行补充说明。回归含 RDP 判定单测。 |
| G4 环境变量 / NRPT / portproxy 无备份 | 闭环 | 备份新增 `env-proxy.json`、`nrpt.json`、`portproxy.nsh`（第 365–382 行）；`Restore-Backup` 新增 2b / 2c / 2d 三段恢复（第 805–844 行）；新增 `-BackupOnly`。回归「10 个备份文件齐全」「Restore(同值): portproxy 恢复步骤存在（非管理员标注跳过）」PASS。 |
| G5 路径含 `'` / 末尾 `\` | 闭环（代码） | `Engine.PsQuote`（第 296 行，`'`→`''`）与 `Program.QuoteArg`（第 95 行，`JoinArgs` 改用）。 |
| G6 非回环代理恒"存活" | 闭环（代码 + 单测） | `Test-ProxyAlive`（第 207–221 行）对非回环 host:port 做 300 ms TCP 连接测试。 |
| G7 `-Diag` 写备份 | 闭环 | 第 921–922 行：`-Diag` 不调用 `New-Backup`（只写一份日志，README 第 26 / 120 行已说明）。 |
| B7 README 漏项 | 闭环 | 第 110 行补 `int ipv6 reset` 与远程会话说明；第 120 行备份清单补 `winhttp.json` / `env-proxy.json` / `nrpt.json` / `portproxy.nsh`；第 129 行回滚范围改写；B8 新增 SmartScreen FAQ（第 146 行）。 |

### release 复核

- `release\NetFix-v1.2.0-win-x64.zip`：79 346 B，条目恰为 `NetFix.exe / NetFix.ps1 / NetFix.bat / NetFix-Diag.bat / README.md` 5 个。
- `SHA256SUMS.txt`：`515234d106865098f44690565c742f5b63deec6e082a4ffd2bf1d2d19b74574d *NetFix-v1.2.0-win-x64.zip`，与 `Get-FileHash` 实际值一致。
- 包内 5 个文件与仓库对应文件 SHA256 全部相同；因此包内 exe 的内嵌引擎 = 仓库 exe 的内嵌引擎 = 磁盘 `NetFix.ps1`（62 175 B，BOM 完好）。

### 回归脚本

`powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\regress.ps1`：**110 PASS / 0 FAIL，RESULT: PASS**，23.5 s（新增 FindingsAfter 形状、梯子判定单测、RDP 判定、`-BackupOnly`、portproxy / NRPT 恢复步骤等用例）。

### 遗留（不阻塞）

1. 梯子后台服务的诊断状态为 `OK`（复核要求写 INFO），功能等价，可按产品口径统一。
2. bat 参数透传往返测试尚未纳入 `tests\regress.ps1`（本次为手工 cmd.exe 复现通过），建议补一条用例。
3. 管理员路径（真实执行 Disable-NetAdapter / Remove-NetRoute / netsh reset 等）与状态行红 / 琥珀分支仍只有代码审阅与单测覆盖，本环境无法提权实跑。

### 复核总评：PASS

S1、S2 两项严重问题均已修复并有实测证据；G1–G7 与 README 同步项全部闭环或为可接受的提示方案；release 与回归全部通过。

---

## v1.2.1 复审（2026-12-17 18:19–18:38）

- 复审范围：`NetFix.ps1`（`$script:EngineVersion = '1.2.1'`，65 238 B）、`src\NetFixUI.cs`（`Engine.Version = "1.2.1"`）、`build.ps1`、`NetFix.bat`、`NetFix-Diag.bat`、`README.md`、`tests\regress.ps1`、`release\`、GitHub v1.2.1 发布页
- 复审环境：同前（zh-CN，2560×1440 @150% DPI，非管理员会话），Windows PowerShell 5.1 + pwsh 7；用户 18:10 的真实管理员日志 `netfix-20261217-181036.log`（v1.2.0，`-Deep -DisableTun`）作为对照基准
- 方式：只读代码审阅 + 单测级验证（AST 抽取函数做桩测试、复刻判定正则跑样本）+ 实测（回归、客户端 deep 演练自截图、release 与 GitHub 资产哈希比对、服务依赖查询）。未改动任何源码；临时测试脚本放在 `%TEMP%\netfix-review\`，仓库内无新增文件（`git status` 0 变更）

### 总评：FAIL（1 项严重必须修复，2 项一般建议同轮修复，其余为建议）

v1.2.1 针对用户 18:10 日志的 5 处改动中，**网卡等待（5–60 s + 非 APIPA + 20 s 续租 + 进度）、`Restart-Service` 尽力而为、hosts 只计 IP 开头行、Run 噪音过滤 4 项已实测闭环**；但「netsh 按输出判定」这条核心改动的正则漏掉了 netsh 自己的拼写错误 `Sucessfully reset the Winsock Catalog.`——这正是用户机器上 Winsock 重置的真实输出（18:10 日志第 61 行），**结果与 v1.2.0 相同：重置成功却仍被判「失败」**，界面仍会红字「1 步失败」并弹「部分步骤失败」。该问题 1 行正则即可修复（已验证），修后需重新编译 exe（引擎内嵌）并重新发布。

实测通过项（证据见 C 节）：
- 回归脚本 5.1：**110 PASS / 0 FAIL**，38.6 s
- 客户端 `--noelevate --dryrun --nomsg --autorun deep --selfshot`：**exit 0**（7.1 s），轨迹 `RunMode end mode=deep code=0 rows=18 after=18 failed=0 skipped=0`；截图 1492×1106，底色 / 卡片 / WARN 行 / 绿 / 琥珀 / 蓝全部出现，无 FAIL 行
- `NetFix.ps1` UTF-8 BOM（EF BB BF）完好；`NetFix.exe` 1.2.1.0（18:15:26，晚于 `.cs` 18:14:23 与 `.ps1` 18:14:33）；exe 内嵌引擎 65 238 B 与磁盘逐字节一致
- release：zip 82 071 B，恰为 5 个文件，`SHA256SUMS.txt` = `487d5c6b…aba9` 与实际一致；包内 5 文件与仓库逐一 SHA256 相同；GitHub v1.2.1 的 zip / exe / SHA256SUMS 三个资产与仓库逐字节哈希一致
- `Wait-NetworkReady` 桩测试：MinWait 固定等待、169.254.x / 0.0.0.0 / 无 IPv4 / 网卡 Down 均不就绪、60 s 超时、20 s 对每块网卡各续租一次、每 10 s 一条进度、无网卡名不续租、自定义 MinWait/Timeout 全部符合设计；DryRun+Deep 输出中无任何「等待网络恢复」/`renew` 行（零写成立）
- `Set-StrictMode -Version Latest` 下 `-Diag` 无报错；JSON 顶层字段（含 `FindingsAfter`）稳定；PS 5.1 解析与 C# 5（csc 4.0.30319 编译）均通过

### 对照用户 18:10 日志（v1.2.0）逐项核对

| 18:10 日志 | 当时的误导性输出 | v1.2.1 处理 | 结论 |
|---|---|---|---|
| L61–62 `Sucessfully reset the Winsock Catalog.` + L113 步骤「重置 Winsock/TCP 栈 = 失败」 | 成功被判失败 | 改按输出判定，但正则只认 `\bOK\b / Successfully / 成功`，不匹配 netsh 自带拼写错误的 `Sucessfully` | **未覆盖（S1）** |
| L63–74 `Resetting Compartment, OK!` 等 | — | `\bOK\b` 命中 | 覆盖（样本实测） |
| L77–94 `net stop` 的 2191 / 2182 / 2189、`System.Management.Automation.RemoteException`、乱码服务名 | 像报错 | 改为 `Restart-Service -Force -ErrorAction Stop`，失败只打一行灰色 INFO | 覆盖 |
| L43 / 45 / 51 / 53 空 `[INFO]` 行 | 噪音 | `Run` 过滤新增 `$_ -and`（实测空行、`RemoteException`、`More help`、`^\.+$` 均被滤掉） | 覆盖 |
| L96「修复后复检: FAIL 2 / WARN 0」 | 复检红字 | 连通性在 `NetRecovering` 时降为 WARN；但「DNS  xxx 不可达」「没有默认路由」仍记 FAIL | 部分（G1） |
| L99「15 秒内网络尚未恢复」 | 文案 | 60 s 超时 + 每 10 s 进度 + 20 s 续租 | 覆盖 |
| L100–104 验证阶段红色 `[FAIL] DNS/HTTP` | 红字与「结果可能不准确」并存 | `Invoke-Verify` 仍无条件 `Bad` | 未覆盖（G2） |
| L114「1 块网卡；15 秒内网络未恢复」 | — | 改为「60 秒内网络未恢复」/「网络已恢复」 | 覆盖 |
| L136 hosts「13 条」混入 GBK 乱码注释行 | 文案 | 只统计 IP 开头行；对本机 hosts 实测 13 → 12 条 | 覆盖 |
| L95 / 101 / 103 `PS>TerminatingError(Invoke-WebRequest)` | 看起来像异常 | 未处理；实测该行**只写入转录文件，不进 stdout**（界面日志框看不到） | 仅影响日志文件（B6） |

说明：用户 18:10 的场景是 20–40 s 后恢复，v1.2.1 下 `Wait-NetworkReady` 会等到真实 IPv4 后才复检，DNS / HTTP 复检可直接转绿；G1 / G2 只在 60 s 内仍未恢复时出现。

---

### 一、严重（必须修）

#### S1 netsh 成功判定正则漏掉 netsh 自身的拼写错误，Winsock 重置仍被判「失败」

- 位置：`NetFix.ps1` `Invoke-Repair` → 步骤「重置 Winsock/TCP 栈」，第 737 行：
  ```powershell
  $good = ([bool]($txt -match '(?i)\bOK\b|Successfully|成功')) -and (-not [bool]($txt -match '(?i)\bfailed\b|失败'))
  ```
- 现象：`netsh winsock reset` 成功时的真实输出是 **`Sucessfully reset the Winsock Catalog.`**（少一个 c，Windows netsh 自带的拼写错误，中英文系统均为英文输出）+ `You must restart the computer in order to complete the reset.`，整段没有 `OK`、没有正确拼写的 `Successfully`、没有「成功」。按第 737 行：`good = $false` → `Wr "  netsh winsock reset 未见成功标记"` → `$okAll = $false` → 步骤记「失败」→ UI 状态栏红字「1 步失败，详见日志」+ 弹窗「NetFix · 部分步骤失败」。与 v1.2.0 的误导完全一致，而发布说明写的是「现按输出内容判定」。
- 证据：
  1. 用户机器真实输出：`netfix-20261217-181036.log` 第 61–62 行；同系统 `netsh int ip/tcp/ipv6 reset` 的输出含 `OK!`（第 63–74 行），所以其余 4 条命令能判对，唯独 Winsock 判错。
  2. 复刻第 737 行正则跑 12 个样本（C1）：英文成功样本中**只有 `Sucessfully…` 这一条判成 `good=False`**（`Successfully` 正确拼写、`Resetting Compartment, OK!`、`Reset of all TCP parameters OK! / Ok.`、中文「成功地重置了 Winsock 目录」「重置操作已成功完成」均判 True）；失败样本（`The following command was not found`、`重置失败`、`requires elevation`、空输出、含 OK 但含 failed）均判 False。`-notmatch '失败'` 不会被「成功地重置」误伤。
  3. `[bool](…) -and (-not [bool](…))` 的运算符优先级正确（自检通过）。
- 建议修法（已验证）：把 `Successfully` 改为容忍拼写错误的 `Succ?essfully`：
  ```powershell
  $good = ([bool]($txt -match '(?i)\bOK\b|Succ?essfully|成功')) -and (-not [bool]($txt -match '(?i)\bfailed\b|失败'))
  ```
  修正后 12 个样本全部符合预期（含用户机器的真实输出），其余判定不变。可再加一层保险：`$good = $good -or ($c -eq 0 -and $txt -notmatch '(?i)\bfailed\b|失败')`。修后必须 `build.ps1 -Release` 重新生成 exe（引擎内嵌）并重新发布 v1.2.2，同时把 C1 的样本表加进 `tests\regress.ps1`（见 B5）。

---

### 二、一般（建议本轮修复）

#### G1 `NetRecovering` 时只把「连通性」降为 WARN，复检表里「DNS 不可达」「没有默认路由」仍是红色 FAIL

- 位置：`NetFix.ps1` `Invoke-Diagnose` 第 453–467 行（每块 Up 网卡 `Measure-DnsLatency` ≥ 3000 ms → `AddFinding ("DNS " + $a.Name) 'FAIL' … '不可达'`）、第 493 行（无默认路由 → `'默认路由' 'FAIL'`）；第 580 行只对「连通性」做了 `$script:NetRecovering` 分支。
- 现象：深度修复后 60 s 内网络未恢复（`$script:NetRecovering = $true`）时，若网卡已 Up 但 DHCP 未完成（APIPA）且 DNS 为静态配置（用户机器正是 223.5.5.5 / 223.6.6.6），复检中「DNS WLAN 2」记 FAIL「不可达」，无默认路由时再记一条 FAIL；这两行在 UI 表格里是红色、DNS 状态卡显示红字「失败」，与琥珀色的「连通性 WARN 网络恢复中」口径矛盾，汇总行为「修复后复检: FAIL n / WARN 1」。v1.2.0 的「FAIL 2 / WARN 0」在 v1.2.1 下变成「FAIL 1 / WARN 1」（默认路由仍在时）。
- 证据：代码走查（上述三处）；用户 18:10 日志 L96 的 2 条 FAIL 在静默复检中不打印明细，按代码推断即「DNS 不可达」与「连通性」。
- 建议修法：在 `Invoke-Diagnose` 中，`$script:NetRecovering` 为真时把 DNS 时延 ≥ 3000 ms 与「没有默认路由」两条分支改为 `WARN`，详情加「（网络恢复中）」，建议列写「1–2 分钟后重新诊断」；或更简单：`NetRecovering` 时跳过 `Measure-DnsLatency`，直接记 WARN。

#### G2 「3/3 验证」阶段在网络恢复中仍打印红色 `[FAIL]`，与表格琥珀口径不一致

- 位置：`NetFix.ps1` `Invoke-Verify` 第 791–803 行。
- 现象：`$script:NetRecovering` 时先打一行 WARN「…以下验证结果可能不准确…」，紧接着 DNS / HTTP 失败仍用 `Bad` 打成红色 `[FAIL] DNS 解析失败（5 秒无结果）` / `[FAIL] HTTP … 失败: 未能解析此远程名称…`，用户看到的是「黄字解释 + 三行红字」，仍会以为修坏了。
- 证据：代码走查；用户 18:10 日志 L99–104 即为该形态（v1.2.1 仅把第一行文案从 15 秒改为 60 秒）。
- 建议修法：`Invoke-Verify` 内按 `$script:NetRecovering` 分支：恢复中用 `Wr` 输出「DNS 暂不可用（网络恢复中，1–2 分钟后复查）」「HTTP 暂不可达（网络恢复中）」；只有非恢复状态才用 `Bad`。

---

### 三、建议

| # | 位置 | 内容 | 修法 |
|---|---|---|---|
| B1 | `NetFix.ps1` 第 773 行 `Restart-Service -Name $svc -Force -ErrorAction Stop` | ① `Restart-Service` 内部 `WaitForStatus` 无超时，服务停在 StopPending 时会无限阻塞整个修复（界面一直「正在深度修复…」）；② `-Force` 会连带停止 / 重启依赖该服务的服务（本机 `sc enumdepend`：NlaSvc 0 个、netprofm 1 个 `NcdAutoSetup`、Dnscache 4 个含 `RemoteAccess` / `RasMan`，当前均已停止，影响有限）；③ Dnscache 重启失败时只有一行灰色 INFO，表格仍记 OK，`StepNote` 只列成功的——Dnscache 是三者中唯一直接影响解析缓存的，失败应可见 | 用 `System.ServiceProcess.ServiceController` 的 `Stop()` / `Start()` + `WaitForStatus(…, [TimeSpan]::FromSeconds(15))`，捕获 `TimeoutException` 后继续下一条；`Dnscache` 失败写进 `StepNote`「Dnscache 未能重启」并打 WARN（NlaSvc / netprofm 维持 INFO） |
| B2 | `NetFix.ps1` `Wait-NetworkReady` 第 299–325 行 | ① 就绪条件只认「默认路由所在网卡 Up + 非 APIPA IPv4」：静态 IP 且无网关的局域网环境每次都会等满 60 s 再报「60 秒内网络未恢复」；② 若 TUN 虚拟网卡仍 Up 且持有默认路由（未加 `-DisableTun`），拿其 198.18.x 地址即判就绪，物理网卡尚未恢复就进入复检；③ 续租时 `Run 'ipconfig' @('/renew', $an)` 会把 `Windows IP Configuration` 等 3 行打进日志 | ① 就绪 = 任一 **非 TUN**（`-not (Test-TunAdapter $_)`）Up 网卡拿到非 APIPA IPv4，默认路由只作加分项；② 排除 `Test-TunAdapter` 的网卡；③ 续租改用 `ipconfig /renew "<名>" \| Out-Null` 或复用 `Invoke-BoundedProcess` |
| B3 | `NetFixUI.cs` `RunMode` 第 847 行；`NetFix.ps1` 第 587–590 行 | 上轮 B4 未处理：梯子在跑时仍直接关闭系统代理（仅琥珀提示）。深度修复同样无「将短暂断网」二次确认（上轮 G3 只做了 RDP 跳过） | `mode != "diag"` 且 `Get-LadderState.Running`（引擎需在 JSON 输出 `LadderRunning`）或 `mode == "deep"` 时弹一次确认 |
| B4 | 多显示器 DPI（`src\app.manifest` `dpiAware=true`；`NetFixUI.cs` `WorkingArea()` 第 574–577 行用 `Cursor.Position`） | 上轮 B1 / B2 未处理，跨屏仍会位图拉伸、尺寸与居中屏幕可能不一致 | 统一用 `Screen.FromHandle(Handle)`；README 说明或改 PerMonitorV2 |
| B5 | `tests\regress.ps1` | v1.2.1 的两处核心逻辑（netsh 判定、`Wait-NetworkReady`）没有任何用例，S1 正因此漏出；bat 参数透传往返用例（上轮遗留）仍缺；管理员路径仍无法覆盖 | 新增第 11 组：① 以本文 C1 的 12 个样本断言判定函数（把第 737 行判定抽成 `Test-NetshOutput` 纯函数）；② 用本文 C2 的桩方法（AST 抽取 `Wait-NetworkReady`，把 `[Diagnostics.Stopwatch]::StartNew()` 替换为假时钟，mock `Get-NetRoute` / `Get-NetAdapter` / `Get-NetIPAddress` / `Start-Sleep` / `Run` / `Inf`）断言 APIPA 过滤、20 s 续租、60 s 超时；已实测在 5.1 下可行 |
| B6 | `NetFix.ps1` `Run` 第 96 行、`Invoke-Diagnose` 第 576 行、`Invoke-Verify` 第 800 行 | 残余噪音：`Windows IP Configuration`、`Current WinHTTP proxy settings:`、`Direct access (no proxy server).` 仍以 `[INFO]` 打出；被 try/catch 捕获的 `Invoke-WebRequest` 错误会往**转录日志**写一行 `PS>TerminatingError(Invoke-WebRequest):"…"`（实测 stdout 0 行，界面不显示） | 过滤正则追加 `^Windows IP Configuration\|^IP 配置\|^-+$`；`Invoke-WebRequest` 改用 `Invoke-BoundedProcess` 或在 catch 中 `$Error.Clear()` 可减少转录噪音（可接受不改） |
| B7 | `NetFix.ps1` 第 77 行 `$script:LadderProcessPattern`；第 448 行 | 上轮 B3 未处理：`meta` / `kuai` / `warp` 等宽泛子串易误匹配；梯子后台服务的诊断状态仍为 `OK`（复核要求 INFO，功能等价） | 加词边界 / 限定完整进程名；状态改 `INFO` 与日志一致 |
| B8 | 上轮 G2（他人凭据提权） | 仍为「仅提示」方案（`CheckOtherAccount` 日志 + 状态行提示），README 第 158 行已说明；本环境无法验证 | 可接受；后续可改为按登录用户 SID 操作 `HKU\<SID>` |
| B9 | `NetFix.ps1` `Show-Banner` 第 348 行 | 标题横幅写死 `v1.2`，与 `EngineVersion` 不同步 | 改为 `"v" + $script:EngineVersion` |

上轮问题闭环状态：S1 / S2 / G1 / G3–G7 / B5 / B6 / B7 / B8 / B10 已闭环（本轮复核 `git status` 干净，`.gitignore` 已覆盖 `engine\`、`release\`、`_*.png` 等测试产物）；B1 / B2 / B3 / B4（现 B3 / B4 / B7）与 bat 透传用例（现 B5）仍开放；本轮新增 S1、G1、G2 三项。

---

### C. 实测记录

#### C1 netsh 判定正则样本（复刻第 737 行，PS 5.1，`%TEMP%\netfix-review\regex.ps1`）

| 样本 | 现正则 good | `Succ?essfully` 修正后 | 期望 |
|---|---|---|---|
| `Sucessfully reset the Winsock Catalog.` + `You must restart the computer…`（用户 18:10 日志 L61–62 原文） | **False（误判）** | True | True |
| `Successfully reset the Winsock Catalog.`（正确拼写） | True | True | True |
| `Resetting Compartment Forwarding, OK!` / `Resetting Compartment, OK!` / `Resetting Control Protocol, OK!`（L63–65 / L72–74） | True | True | True |
| `Reset of all TCP parameters OK!` / `Ok.`（L67–68） | True | True | True |
| 中文 `成功地重置了 Winsock 目录。` / `你必须重新启动计算机才能完成重置。` | True | True | True |
| 中文 `重置操作已成功完成。` | True | True | True |
| `The following command was not found: winsock resetx.` | False | False | False |
| `重置失败。` | False | False | False |
| `The requested operation requires elevation (Run as administrator).` | False | False | False |
| 空输出 | False | False | False |
| `Resetting Compartment, OK!` + `Operation failed.` | False | False | False |

12 个样本中仅第一条误判，即 S1。

#### C2 `Wait-NetworkReady` 桩测试（PS 5.1，`%TEMP%\netfix-review\wnr.ps1`，AST 抽取函数 + 假时钟 + 命令 mock）

| 场景 | 结果 |
|---|---|
| A 默认路由 + Up + 192.168.1.10 | `true`，第 1 次轮询即返回；先 `Start-Sleep 5`，无续租、无进度行 |
| B 169.254.10.20 → 无 IPv4 → 0.0.0.0 → 0.0.0.0+10.1.2.3 | 前 3 次不就绪，第 4 次 `true`（时钟 8 s） |
| C 始终无默认路由，网卡名 `WLAN 2` / `Ethernet` | 60 s 返回 `false`；20 s 时各续租一次（`ipconfig /renew WLAN 2`、`/renew Ethernet`）；进度行在 5 / 15 / 25 / 35 / 45 / 55 s 共 6 条，另有 2 条「等待 20 秒仍未拿到 IPv4，尝试 DHCP 续租」INFO |
| D 无默认路由且 `AdapterNames` 为空 | `false`，`Run` 调用 0 次 |
| E 路由所在网卡 Down（有旧 IP）→ Up + 169.254.1.1 → Up + 192.168.1.10 | 第 3 次轮询才 `true` |
| F `Wait-NetworkReady 2 25` | 25 s 超时，首个 sleep 为 2 s |

脚本自身断言 8 PASS / 1 FAIL，唯一 FAIL 是 C 场景我把 `Inf` 总数写成 6（漏算了 2 条续租 INFO），函数行为正确。DryRun 下 `Invoke-Step` 第 136 行早返回，`Wait-NetworkReady` 不会执行：`-DryRun -SkipBackup -Deep -DisableTun` 实跑 102 行输出中「等待网络恢复」/ `renew` / 「等待 20 秒」均为 0 行，三步均记「演练」。

#### C3 回归脚本（`powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\regress.ps1`）

**110 PASS / 0 FAIL，RESULT: PASS**，38.6 s，非管理员。JSON 形状（含 `FindingsAfter`）、DryRun 零写、`-Diag` 不备份、`-BackupOnly` 10 文件、梯子判定 / 代理存活 / RDP 单测、`StrictMode Latest` 下 `-Diag` 无报错全部通过；`DryRun+Deep` 的 Actions 为 7 步全「演练」。

#### C4 客户端（CreateProcess，`UseShellExecute=false`）

`--noelevate --dryrun --nomsg --autorun deep --selfshot <png> --trace <log>`：首次 hwnd 256 ms 出现，**退出码 0**（7.1 s），stderr 无内容，无残留进程。轨迹：`engine ready at …\engine\NetFix.ps1 (65238 bytes, need=False)`、`dpiK=1.50 bounds 1492×1106`、`RunMode end mode=deep code=0 rows=18 after=18 failed=0 skipped=0 ms=6694`、`selfshot -> Close()`。沙箱下 exe 写不了 `%TEMP%`（PNG / 轨迹改放可写的 `engine\` 目录后取到，用后已删除）。`DrawToBitmap` 截图像素统计：底色 `14161B` 447 858、卡片 `1E2128` 899 721、WARN 行 `3A2E16` 31 212（非管理员提示）、绿 `22C55E` 11 673、琥珀 `F59E0B` 13 464、蓝 `3B82F6` 9 468、FAIL 行 `3A1D1F` 0（演练无失败步骤）；日志底 `0F1115` 为 0 属 `DrawToBitmap` 不渲染 RichTextBox 的已知限制。

#### C5 release 与 GitHub

- `release\NetFix-v1.2.1-win-x64.zip`：82 071 B，条目恰为 `NetFix.exe / NetFix.ps1 / NetFix.bat / NetFix-Diag.bat / README.md` 5 个，每个条目与仓库文件 SHA256 相同。
- `SHA256SUMS.txt`：`487d5c6b1f181374d65818e40480322ba8dfc1e6b5c0e181abf6600c3422aba9 *NetFix-v1.2.1-win-x64.zip`，与 `Get-FileHash` 一致。
- exe：文件版本 1.2.1.0，`Assembly.GetManifestResourceStream("NetFix.ps1")` 读出 65 238 字节，与磁盘 `NetFix.ps1` 逐字节一致，BOM `EF BB BF` 完好。
- GitHub（`gh` 2.96.0）：`v1.2.1` 已发布（非 draft / 非 prerelease，2026-12-17 10:16 UTC），资产 `NetFix-v1.2.1-win-x64.zip` 82 071 B、`NetFix.exe` 400 384 B、`SHA256SUMS.txt` 93 B，下载后与仓库 zip / exe / SUMS 哈希逐一相同；发布说明中的 SHA256 与实际一致。仓库描述、10 个 topics 正常，首页 README 14 996 B 与本地 README 一致。发布说明写有「现按输出内容判定」，与 S1 的实际行为不符，修复后需同步更新发布说明。

#### C6 其他

- hosts：对本机 `hosts` 用第 564 行正则实测，13 条非注释行中计入 12 条；被排除的是带 BOM / 零宽字符前缀、含 `127.0.0.1 store.ubisoft.com` 的注释行（18:10 日志 L136 混入的那条）。
- `Run` 过滤：`netsh winhttp show proxy` 与 `ipconfig /all` 的原始空行（长度 0）、`RemoteException`、`More help` 均被第 96 行滤掉；残余噪音见 B6。
- `PS>TerminatingError` 复现：与引擎相同的 `powershell.exe -Command` + `Start-Transcript` + try/catch 下，转录文件含该行，stdout 0 行。
- `sc enumdepend`：NlaSvc 0 个依赖项；netprofm 1 个（`NcdAutoSetup`，已停止）；Dnscache 4 个（含 `RemoteAccess`、`RasMan`，均已停止）。
- 本轮改动未引入新问题：BOM 完好；`Restart-Service -WarningAction`、`Get-NetIPAddress -AddressFamily` 等均为 5.1 可用参数；`Set-StrictMode -Version Latest` 无未定义变量；JSON 字段集合不变；C# 5 编译通过（exe 由系统 csc 4.0.30319 生成且晚于源码）。

---

### 必须修清单

1. **S1** `NetFix.ps1` 第 737 行判定正则改为 `(?i)\bOK\b|Succ?essfully|成功`（已用用户机器的真实输出验证），修后 `build.ps1 -Release` 重新生成 exe 与 zip，重新发布并更正发布说明。
2. 随 S1 一起把 C1 的 12 个样本与 C2 的 `Wait-NetworkReady` 桩测试加进 `tests\regress.ps1`（B5），避免再漏。

建议同轮处理：G1（恢复中 DNS / 默认路由降为 WARN）、G2（验证阶段恢复中用 WARN）；B1（`Restart-Service` 加超时、Dnscache 失败可见）。
