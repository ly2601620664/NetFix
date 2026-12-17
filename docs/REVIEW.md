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
