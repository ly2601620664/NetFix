# NetFix v1.2.1 · 梯子残留网络一键修复（免重启）

梯子 / VPN / 代理 / 加速器退出之后上不了网、网速变慢、非要重启电脑才恢复 —— NetFix 一键修复。
修复前自动备份、支持一键回滚；免安装、单文件、零依赖，只用 Windows 自带的 PowerShell 5.1 与 .NET Framework。

- 支持 **Windows 10 / 11（x64）**，中文界面
- 两种入口：**图形界面** `NetFix.exe`（推荐）和**命令行** `NetFix.bat`
- 不联网、不下载、不收集任何数据、不加启动项、不驻留

![NetFix 界面预览](docs/preview-fix.png)

> 截图为 150% 缩放下的实际窗口（演练模式）。

## 下载与安装

- **普通用户**：到 [Releases](https://github.com/ly2601620664/NetFix/releases/latest) 下载 `NetFix-v1.2.1-win-x64.zip`，解压后双击 `NetFix.exe`（包内附带命令行入口和本说明）
- 校验下载完整性：包内/发布页附有 `SHA256SUMS.txt`，可用 `CertUtil -hashFile NetFix-v1.2.1-win-x64.zip SHA256` 比对
- 本仓库只放源码，**不含编译产物**；想自己编译见文末「从源码构建」
- exe 未做代码签名，Windows SmartScreen 可能提示「未知发布者」，点「更多信息 → 仍要运行」即可（FAQ 有说明）

## 文件说明

| 文件 | 用途 |
|---|---|
| `NetFix.exe` | 图形界面，双击即用（推荐）。引擎已内嵌，单独一个文件也能运行 |
| `NetFix.bat` | 命令行入口：自动请求管理员权限，参数（含引号、空格）原样交给提权后的进程 |
| `NetFix-Diag.bat` | 只读诊断（不修改设置、不创建备份，仅写一份日志），不需要管理员权限 |
| `NetFix.ps1` | 修复引擎（上面三个都调用它；也可以直接用 PowerShell 运行） |
| `README.md` | 本说明 |

## 它能解决什么

| 症状 | 根因 | NetFix 的处理 |
|---|---|---|
| 梯子退出后上不了网 / 换一个梯子连不上 | 系统代理指向已退出的 `127.0.0.1:端口`；TUN 模式残留覆盖路由 `0.0.0.0/1` + `128.0.0.0/1` | 关闭系统代理、清掉残留代理字段、删除绑定在已断开网卡上的覆盖路由、按需禁用残留 TUN 网卡 |
| 用完梯子网速变慢 | DNS 指向 `198.18.x` fake-ip 或梯子内网地址、DNS 响应慢、残留 ProxyServer | DNS 改回自动获取、刷新 DNS 缓存、清理残留代理设置 |
| 必须重启电脑才恢复 | Winsock / TCP-IP 协议栈状态卡死、网卡驱动栈未重载 | `-Deep`：重置 Winsock / TCP-IP 栈并重载网卡驱动栈，代替重启 |

引擎**不会**做的事：不改 hosts 文件（只提示）、不删除非 Microsoft 的 Winsock LSP 条目（只提示）、不卸载网卡驱动、不删梯子程序或配置。
梯子仍在运行时（活跃网卡上的覆盖路由、仍在监听的本地代理端口）只提示不删除，避免把正在用的梯子弄断。

## 快速开始

**第 0 步：先退出所有梯子 / 代理 / 抓包工具 / 游戏加速器**（包括 TUN 模式、系统代理开关）。梯子还在跑时，NetFix 会跳过相关修复步骤并提示你——这是保护，不是故障。

### 方式 A：图形界面（推荐）

1. 双击 `NetFix.exe`，弹出「用户账户控制」（UAC）时点 **是**
2. 打开后自动做一次只读诊断，问题按 红（需要修）/ 黄（建议关注）/ 绿（正常）标在表格里
3. 点 **「一键修复」**。修复前自动备份到 `%LOCALAPPDATA%\NetFix\backup-<时间>\`，日志框实时显示每一步
4. 修完还慢或不通：点 **「深度修复（替代重启）」**
5. 还不行：确认梯子已全部退出，勾选 **「修复时禁用残留 TUN 网卡」** 后再深度修复

可勾选项：**修复时禁用残留 TUN 网卡**（`-DisableTun`）、**强制 DNS 改回自动**（`-ResetDns`）、**DHCP 续租**（`-Renew`）。
按钮：**仅诊断**（只看不改）、**一键修复**、**深度修复（替代重启）**。

### 方式 B：命令行

```bat
NetFix.bat            （双击或在 cmd 里运行；自动请求管理员权限，修完暂停等待按键）
NetFix.bat -Deep -DisableTun
NetFix-Diag.bat       （只读诊断，不需要管理员权限）
```

在 cmd 里运行时请先 `cd` 到本目录，或给路径加引号，例如 `"C:\Tools\NetFix\NetFix.bat" -Deep`。
bat 文件里的提示是英文（cmd 代码页限制），引擎输出仍是中文。

## 参数表（`NetFix.bat` / `NetFix.ps1` 通用）

| 参数 | 作用 |
|---|---|
| `-Diag` | 只诊断：不修改任何系统设置，不创建备份，仅写一份日志 |
| `-BackupOnly` | 只备份当前网络配置（见「备份与回滚」），不诊断、不修复 |
| `-DryRun` | 演练：只打印将要执行的操作，不写注册表、不改 DNS、不备份、不写日志 |
| `-Deep` | 深度修复：重置 Winsock / TCP-IP 栈 + 重载网卡驱动栈（代替重启）；执行期间网络会短暂中断（几秒到几十秒）；远程桌面（RDP）会话中会自动跳过网卡重载并提示，避免切断远程连接 |
| `-DisableTun` | 禁用仍处于启用状态的 TUN / TAP / Wintun 虚拟网卡，然后清理其覆盖路由 |
| `-ResetDns` | 强制所有网卡 DNS 改回自动获取（默认只在 DNS 指向梯子地址或响应慢时才改） |
| `-ResetIpv6` | 重置 IPv6 协议栈（`netsh int ipv6 reset` + 重载 IPv6 绑定），用于「网页时好时坏 / IPv6 假死」 |
| `-NoReload` | 配合 `-Deep`：只重置协议栈，不重载网卡 |
| `-Renew` | 额外执行 DHCP 释放并续租 |
| `-SkipBackup` | 跳过备份（不推荐） |
| `-Restore DIR` | 从备份目录回滚（见下一节） |
| `-JsonOut FILE` | 把诊断 /修复结果写成 JSON（供脚本或界面读取） |
| `-BackupRoot DIR` | 备份与日志根目录，默认 `%LOCALAPPDATA%\NetFix` |

示例：

```bat
NetFix.bat -Deep -DisableTun
NetFix.bat -Restore "%LOCALAPPDATA%\NetFix\backup-20260101-120000"
powershell -NoProfile -ExecutionPolicy Bypass -File ".\NetFix.ps1" -DryRun
```

注意：`-Restore` 的路径末尾不要带反斜杠（Windows 命令行会把 `\"` 当成转义）。

### 图形界面的调试参数（一般用不到）

| 参数 | 作用 |
|---|---|
| `--noelevate` | 不请求管理员权限：需要管理员的步骤会被跳过，但当前用户的系统代理、代理环境变量、DNS 缓存等用户级设置仍会被处理 |
| `--dryrun` | 演练模式 |
| `--nomsg` | 结束后不弹结果对话框 |
| `--autorun diag\|fix\|deep` | 启动后自动执行指定模式（用于自动化测试） |
| `--selfshot FILE.png` | 把窗口保存为图片后退出 |
| `--trace FILE` | 把运行轨迹写到指定日志（排查启动问题时用） |
| `--engine DIR` | 指定引擎释放目录（默认 `%LOCALAPPDATA%\NetFix\engine\`） |

## 修复流程

引擎分三步：**1/3 诊断（只读）→ 2/3 修复 → 3/3 验证**，最后给出结果汇总。修复步骤依次为：

1. 关闭系统代理，删除残留的 `ProxyServer` / `AutoConfigURL` / `ProxyOverride`，刷新 WinINET
2. 重置 WinHTTP 代理（`netsh winhttp reset proxy`）
3. 清理 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `FTP_PROXY` 等代理环境变量
4. DNS：仅在指向 `198.18.x` / `127.x` 等梯子地址或响应超过 1.2 秒时，改回自动获取；`-ResetDns` 则强制全部改回
5. 刷新 DNS 缓存（`ipconfig /flushdns`）
6. 清理 NRPT DNS 策略、`netsh portproxy` 转发规则
7. 处理残留虚拟网卡：`-DisableTun` 时禁用仍在启用的 TUN / TAP 网卡
8. 删除 TUN 覆盖路由（`0.0.0.0/1`、`128.0.0.0/1`）与 fake-ip 路由（`198.18.x` / `198.19.x`）——只删绑定在**已断开**网卡上的
9. 恢复 NCSI 主动探测（任务栏「无 Internet」误报）
10. `-Deep`：`netsh winsock reset` + `netsh int ip/tcp/ipv4/ipv6 reset`，再重载物理网卡驱动栈（代替重启，期间网络短暂中断）；通过远程桌面连接时自动跳过网卡重载并提示
11. `-ResetIpv6`：`netsh int ipv6 reset` 并重载 IPv6 绑定
12. 重启 `Dnscache` / `NlaSvc` / `netprofm` 服务；`-Renew` 时额外 DHCP 续租
13. 验证：DNS 解析 + HTTP 连通性测试

非管理员运行时，需要管理员权限的步骤会被跳过，汇总里会明确提示改用管理员身份重跑。

## 备份与回滚

- 备份目录：`%LOCALAPPDATA%\NetFix\backup-<yyyyMMdd-HHmmss>\`
  包含 `Internet-Settings.reg`（系统代理）、`winhttp.json`（WinHTTP 代理）、`env-proxy.json`（代理环境变量，用户级 / 系统级）、`nrpt.json`（NRPT DNS 规则）、`portproxy.nsh`（portproxy 转发，可直接 `netsh exec`；旧版本为 `portproxy.txt`）、`dns.json`、`hosts.bak`、`route-print.txt`、`winsock-catalog.txt`；`-Diag` 不创建备份
- 日志目录：`%LOCALAPPDATA%\NetFix\logs\netfix-<时间>.log`（`-DryRun` 不写日志）
- 回滚：

  ```bat
  NetFix.bat -Restore "%LOCALAPPDATA%\NetFix\backup-20260101-120000"
  ```

  会恢复系统代理注册表、WinHTTP 代理（需要管理员）、代理环境变量（用户级 / 系统级）、NRPT 规则、portproxy 转发（需要管理员）、hosts、各网卡 DNS，并刷新 DNS 缓存。
- 回滚覆盖的是上面列出的那些设置；路由表与 Winsock 目录的备份仅供查看，重置本身是「恢复系统默认」，不需要也不支持逐条还原。

## 系统要求

- Windows 10 / 11，x64（`NetFix.exe` 为 AnyCPU，在 64 位系统上以 64 位运行）
- PowerShell 5.1 与 .NET Framework 4.x（系统自带，无需安装）
- 不需要网络，不下载任何东西

## FAQ

**刚做完深度修复，界面显示 DNS / HTTP 失败？**
深度修复会重载网卡驱动栈（替代重启），Wi-Fi 重新连接 + DHCP 拿地址通常需要 10–60 秒。NetFix 会最多等 60 秒再复检，期间日志会显示「等待网络恢复…」；若复检仍标「网络恢复中」或失败，等 2 分钟后点「仅诊断」或运行 `NetFix-Diag.bat` 复查，一般此时已经恢复。

**Q：修完要不要重启电脑？**
默认不需要。`-Deep` 会重载网卡驱动栈来代替重启。极少数情况下 Windows 在 Winsock 重置后仍提示重启，按提示重启一次即可。

**Q：为什么会弹 UAC / 为什么要管理员权限？**
修改 WinHTTP 代理、DNS、路由、网卡和服务都需要管理员权限，只读诊断不需要。双击 `NetFix.exe` 或 `NetFix.bat` 会自动请求一次，点「是」即可。不想提权：用 `NetFix-Diag.bat`，或 `NetFix.exe --noelevate`（只做不需要管理员的步骤）。
如果你的账户是标准用户、UAC 要求输入另一个管理员账号的密码，提权后的进程会以那个账号身份运行，当前登录用户的系统代理设置可能不在清理范围内——建议用当前登录的 administrators 账户运行。

**Q：双击 `NetFix.exe` 时 Windows 弹出「已保护你的电脑」（SmartScreen）或「未知发布者」？**
exe 没有数字签名（代码签名证书需要购买），从网上下载的压缩包带着「来自互联网」的标记，Windows 第一次运行必定提示。确认压缩包的 SHA256 与 `release\SHA256SUMS.txt` 一致后，点「更多信息」→「仍要运行」即可；之后不会再弹。

**Q：杀毒软件报毒怎么办？**
本工具会用 PowerShell 写注册表、改网络设置、重置 Winsock —— 这些行为和部分「系统优化 / 网络修复」类软件的启发式规则相似，所以偶尔被误报。NetFix 不联网、不下载、不驻留、不加启动项、不读写个人文件；整个程序就是这几份可见的脚本和源码。可在 `release\SHA256SUMS.txt` 核对压缩包哈希后加入信任。

**Q：修完还是上不了网？**
按顺序排查：① 确认所有梯子、代理、抓包、加速器都已完全退出（含 TUN 模式和系统代理开关）；② 运行 `NetFix.bat -Deep -DisableTun`；③ 用 `NetFix-Diag.bat` 看诊断明细，确认代理、DNS、路由都是绿色；④ 检查路由器 / 光猫，或重装网卡驱动。

**Q：会改我的 hosts 文件吗？**
不会。hosts 里的自定义映射只会被列出来提示，不会修改。

**Q：会不会把我的梯子弄坏？**
不会删除梯子程序、配置或账号信息，只清理 Windows 网络设置里的残留。梯子正在运行时，活跃的代理端口和覆盖路由只提示不处理。

**Q：支持中文路径、带空格的路径吗？**
支持。`NetFix.bat` 通过环境变量把参数原样交给提权后的进程，带引号、带空格、带撇号的路径都会完整到达引擎（例如 `NetFix.bat -Restore "C:\Temp Dir\backup-20260101-120000"`）。

**Q：在非中文系统上能用吗？**
能用。引擎输出为 UTF-8 中文，bat 会把控制台切换到 UTF-8 代码页；若系统字体不含中文，中文会显示为方块，但功能不受影响。

**Q：可以不备份吗？**
可以加 `-SkipBackup`，但不建议——备份只占用几百 KB。

## GitHub 调研结论（2026-12）

GitHub 上没有高星（> 200★）的同类工具，只有几个小仓库：

| 仓库 | 许可证 | ★ | 语言 | 说明 |
|---|---|---|---|---|
| <https://github.com/Npc888666/npc-net-repair> | MIT | 4 | PowerShell | 思路最接近：10 阶段修复 + 备份回滚 |
| <https://github.com/shangguanyiyu0011/NetworkRescue> | GPL-3.0 | 2 | C# | 偏诊断，功能全但体积大 |
| <https://github.com/AlexRabbit/Ultimate-Internet-Repair> | — | 4 | Python / PyQt6 | 29 步暴力重置，可能仍需重启 |
| <https://github.com/dyingsu/nolsp> | — | 160 | 仅二进制 | 只提供 NoLsp.exe 下载，无源码，仅修 WSL2 的 LSP 报错 |

（星数为调研时的数据；链接以调研记录为准。）

NetFix 针对梯子场景做了更精准的处理：TUN 覆盖路由、fake-ip DNS、残留代理死端口、免重启的网卡驱动栈重载；再加上单文件、自动备份可回滚、图形界面与命令行双入口。

## 从源码构建

只需 Windows 自带的 .NET Framework（`csc.exe`），无需安装 SDK；PowerShell 7（`pwsh`）和 Windows PowerShell 5.1（`powershell.exe`）都可以运行：

```powershell
pwsh -File build.ps1 -Release
# 或
powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1 -Release
```

| 参数 | 说明 |
|---|---|
| `-NoIcon` | 不重新生成图标（已存在 `src\NetFix.ico` 则沿用，否则编译出的 exe 不带图标） |
| `-Version x.y.z` | 指定版本号（默认读取 `NetFix.ps1` 里的 `EngineVersion`） |
| `-Release` | 编译成功后生成 `release\NetFix-v<版本>-win-x64.zip` 与 `release\SHA256SUMS.txt` |

源码：`src\NetFixUI.cs`（C# 5，WinForms 图形界面）、`src\app.manifest`、`NetFix.ps1`（引擎，编译时内嵌进 exe）。

校验发布包：

```powershell
Get-FileHash .\release\NetFix-v1.2.1-win-x64.zip -Algorithm SHA256
# 与 release\SHA256SUMS.txt 对比；Linux / macOS 可直接：sha256sum -c SHA256SUMS.txt
```
