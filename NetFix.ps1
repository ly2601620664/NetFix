#Requires -Version 5.1
<#
.SYNOPSIS
    NetFix —— 梯子（VPN/代理）退出后网络残留一键修复
.DESCRIPTION
    专治三类问题：
      1) 梯子退出后上不了网 / 换一个梯子连不上
      2) 用完梯子网速变慢（DNS 慢、代理残留、路由绕路）
      3) 必须重启电脑才能恢复（TUN 覆盖路由、驱动栈卡死）
    修复前自动备份到 %LOCALAPPDATA%\NetFix，支持 -Restore 回滚（系统代理/PAC、WinHTTP、hosts、DNS）。

    安全约束：
      - TUN 覆盖路由（0.0.0.0/1、128.0.0.0/1）只在所在网卡非 Up 时删除；-DisableTun 先禁用网卡、确认 Down 后再删
      - 检测到梯子进程 / 存活代理端口时，不禁用活动虚拟网卡、不删活动路由
      - -DryRun 不做任何写操作（不写注册表、不改 DNS、不重载网卡、不备份、不写日志）
      - 非管理员运行时，需要提权的步骤逐项标注“跳过(需管理员)”并在结尾汇总
      - 诊断只读：残留 PAC、Winsock 非 Microsoft LSP 条目、Hyper-V/WSL vEthernet 只提示不改动
      - -JsonOut：Findings 为修复前诊断，FindingsAfter 为修复后静默复检（结构相同；-Diag/-BackupOnly/-Restore 下为空数组）
.PARAMETER ResetIpv6
    可选：重置 IPv6 协议栈（netsh int ipv6 reset + 重载物理网卡 ms_tcpip6 绑定），用于 IPv6 假死
.PARAMETER DisableTun
    禁用仍在 Up 的虚拟网卡（TUN/TAP/Wintun 等），然后清理其覆盖路由
.PARAMETER BackupOnly
    只做备份（系统代理/PAC、WinHTTP、DNS、hosts、代理环境变量、NRPT、portproxy、路由表、Winsock 目录），不诊断不修复
.EXAMPLE
    .\NetFix.ps1 -Diag                 只诊断，不改任何东西（只写一份日志，不备份）
    .\NetFix.ps1                       修复（先退出所有梯子再运行）
    .\NetFix.ps1 -Deep                 深度修复：重置 Winsock/TCP 栈 + 重载网卡（替代重启）
    .\NetFix.ps1 -ResetIpv6             IPv6 假死时重置 IPv6
    .\NetFix.ps1 -BackupOnly            只备份当前网络配置
    .\NetFix.ps1 -Restore "C:\Users\x\AppData\Local\NetFix\backup-20260101-120000"
#>
[CmdletBinding()]
param(
    [switch]$Diag,
    [switch]$DryRun,
    [switch]$Deep,
    [switch]$ResetDns,
    [switch]$ResetIpv6,
    [switch]$DisableTun,
    [switch]$NoReload,
    [switch]$Renew,
    [switch]$SkipBackup,
    [switch]$BackupOnly,
    [string]$Restore,
    [string]$JsonOut,
    [string]$BackupRoot
)

$ErrorActionPreference = 'Continue'
Set-StrictMode -Version 2.0
if(-not $BackupRoot){
    $base = [Environment]::GetFolderPath('LocalApplicationData')
    if(-not $base){ $base = $env:TEMP }
    if(-not $base){ $base = $PSScriptRoot }
    $BackupRoot = Join-Path $base 'NetFix'
}

$script:EngineVersion = '1.2.2'
$script:DryRun   = [bool]$DryRun
$script:Deep     = [bool]$Deep
$script:IsAdmin  = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$script:Ts       = Get-Date -Format 'yyyyMMdd-HHmmss'
$script:Findings      = New-Object System.Collections.ArrayList
$script:FindingsAfter = New-Object System.Collections.ArrayList   # 修复后复检结果（-JsonOut 的 FindingsAfter）
$script:FindingTarget = $script:Findings                           # AddFinding 当前写入的列表（复检时切到 FindingsAfter）
$script:Quiet        = $false                                     # 复检时静默：不重复打印诊断行，只写列表
$script:Actions      = New-Object System.Collections.ArrayList
$script:AdminSkipped = New-Object System.Collections.ArrayList
$script:DisabledTuns = New-Object System.Collections.ArrayList
$script:StepNote = ''
$script:Ladder   = $null
$script:NetRecovering = $false
$script:InternetSettings = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$script:TunPattern = 'TAP-Windows|TAP-|TUN|Wintun|WireGuard|Clash|sing-box|Mihomo|Meta|OpenVPN|ZeroTier|Tailscale'
$script:BadDnsPattern = '^(198\.1[89]\.|127\.|0\.0\.0\.0|169\.254\.|::1$|::$)'
$script:LadderProcessPattern = 'clash|mihomo|verge|v2ray|xray|sing-box|singbox|nekoray|nekobox|hysteria|trojan|shadowsocks|ss-local|wireguard|openvpn|openconnect|tailscale|zerotier|tun2socks|netch|proxifier|speedify|warp|letsvpn|kuai|jiasu'
$script:LadderPorts = @(7890,7891,7892,7893,7897,7898,7899,9090,9097,1080,1081,2080,10808,10809,20170,20171,20172,8118,8119)

function W    { param($m,$c='Gray') Write-Host $m -ForegroundColor $c }
function Step { param($t) if($script:Quiet){ return }; Write-Host ''; Write-Host ("=== " + $t + " ===") -ForegroundColor Cyan }
function Ok   { param($m) if($script:Quiet){ return }; Write-Host ("  [OK]   " + $m) -ForegroundColor Green }
function Bad  { param($m) if($script:Quiet){ return }; Write-Host ("  [FAIL] " + $m) -ForegroundColor Red }
function Wr   { param($m) if($script:Quiet){ return }; Write-Host ("  [WARN] " + $m) -ForegroundColor Yellow }
function Inf  { param($m) if($script:Quiet){ return }; Write-Host ("  [INFO] " + $m) -ForegroundColor DarkGray }
function AddFinding { param($n,$s,$d,$g) [void]$script:FindingTarget.Add([pscustomobject]@{项目=$n;状态=$s;详情=[string]$d;建议=[string]$g}) }
function AddAction   { param($n,$d,$s) [void]$script:Actions.Add([pscustomobject]@{步骤=$n;详情=[string]$d;结果=[string]$s}) }

function Run {
    param([string]$Exe,[string[]]$ArgList)
    if($script:DryRun){ Inf ("[dry-run] " + $Exe + " " + ($ArgList -join ' ')); return $true }
    try {
        $o = & $Exe @ArgList 2>&1
        $c = $LASTEXITCODE
        if($o){
            @($o) | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -and $_ -notmatch 'More help|RemoteException|^\.+$' } | Select-Object -First 3 | ForEach-Object { Inf ("      " + $_) }
        }
        return ($c -eq 0)
    } catch { Wr ("运行失败 " + $Exe + ": " + $_.Exception.Message); return $false }
}
function Get-RegValue {
    param($Path,$Name)
    $o = Get-ItemProperty -Path $Path -ErrorAction SilentlyContinue
    if($o -and $o.PSObject.Properties[$Name]){ return $o.$Name }
    return $null
}
# 读取 JSON 文件为扁平对象数组（PS 5.1 的 ConvertFrom-Json 对顶层数组不再展开，这里经管道展开；单对象/空数组同样兼容）
function Read-JsonArray {
    param([string]$Path)
    try { return @((Get-Content $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop) | ForEach-Object { $_ }) } catch { return @() }
}
function Set-RegVal {
    param($Path,$Name,$Value,$Type='DWord')
    if($script:DryRun){ Inf ("[dry-run] 注册表 " + $Path + "\" + $Name + " = " + $Value); return $true }
    try {
        if(-not (Test-Path $Path)){ New-Item -Path $Path -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null
        return $true
    } catch { Wr ("写注册表失败 " + $Path + "\" + $Name + ": " + $_.Exception.Message); return $false }
}
function Remove-RegVal {
    param($Path,$Name)
    if($script:DryRun){ Inf ("[dry-run] 删除注册表 " + $Path + "\" + $Name); return $true }
    try {
        $v = Get-RegValue $Path $Name
        if($null -ne $v){ Remove-ItemProperty -Path $Path -Name $Name -Force -ErrorAction Stop }
        return $true
    } catch { Wr ("删注册表失败 " + $Path + "\" + $Name + ": " + $_.Exception.Message); return $false }
}
function Test-TunAdapter { param($a) if(-not $a){ return $false }; return ([bool]($a.InterfaceDescription -match $script:TunPattern -or $a.Name -match $script:TunPattern)) }

# 单步执行器：演练只打印；需管理员而非管理员时标注跳过；异常记为失败。Body 最后一个输出为 $true/$false 表示结果
function Invoke-Step {
    param([string]$Name,[string]$Desc,[switch]$Admin,[scriptblock]$Body)
    $script:StepNote = ''
    if($script:DryRun){ Inf ("[dry-run] " + $Name + "：" + $Desc); AddAction $Name $Desc '演练'; return $false }
    if($Admin -and -not $script:IsAdmin){
        Inf ("  [跳过] " + $Name + "（需要管理员权限）")
        AddAction $Name $Desc '跳过(需管理员)'
        [void]$script:AdminSkipped.Add($Name)
        return $false
    }
    try {
        $outs = @(& $Body)
        $stepOk = $true
        if($outs.Count -gt 0){ $last = $outs[$outs.Count - 1]; if($last -is [bool]){ $stepOk = [bool]$last } }
        $d = $Desc; if($script:StepNote){ $d = $Desc + "（" + $script:StepNote + "）" }
        if($stepOk){ AddAction $Name $d 'OK' } else { AddAction $Name $d '失败' }
        return $stepOk
    } catch {
        Wr ("  " + $Name + " 失败: " + $_.Exception.Message)
        AddAction $Name $Desc ('失败: ' + $_.Exception.Message)
        return $false
    }
}
# 限时运行外部程序（避免 ping 等在异常网络下卡死），返回 @{Ok;TimedOut;Out}
function Invoke-BoundedProcess {
    param([string]$Exe,[string[]]$ArgList,[int]$TimeoutMs = 3000)
    $proc = $null
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $Exe
        $psi.Arguments = (($ArgList | ForEach-Object { if($_ -match '\s'){ '"' + $_ + '"' } else { $_ } }) -join ' ')
        $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
        $proc = [Diagnostics.Process]::Start($psi)
        $ao = $proc.StandardOutput.ReadToEndAsync(); $ae = $proc.StandardError.ReadToEndAsync()
        if(-not $proc.WaitForExit($TimeoutMs)){
            try { $proc.Kill() } catch {}
            return @{ Ok = $false; TimedOut = $true; Out = '' }
        }
        return @{ Ok = ($proc.ExitCode -eq 0); TimedOut = $false; Out = ($ao.Result + $ae.Result) }
    } catch { return @{ Ok = $false; TimedOut = $false; Out = $_.Exception.Message } }
    finally { if($proc){ try { $proc.Dispose() } catch {} } }
}
# DNS 时延：直接向指定服务器发 UDP A 查询，硬超时 TimeoutMs（Resolve-DnsName 在断网时会卡 10-15 秒）
function Measure-DnsLatency {
    param($Server,[int]$TimeoutMs = 1500)
    if(-not $Server){ return 9999 }
    $udp = $null
    try {
        $q = New-Object 'System.Collections.Generic.List[byte]'
        $q.AddRange([byte[]](0x12,0x34, 0x01,0x00, 0,1, 0,0, 0,0, 0,0))
        foreach($label in 'www.baidu.com'.Split('.')){ $b = [Text.Encoding]::ASCII.GetBytes($label); $q.Add([byte]$b.Length); $q.AddRange($b) }
        $q.Add(0); $q.AddRange([byte[]](0,1, 0,1))
        $udp = New-Object System.Net.Sockets.UdpClient
        $udp.Connect($Server, 53)
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $sw = [Diagnostics.Stopwatch]::StartNew()
        [void]$udp.Send($q.ToArray(), $q.Count)
        $ep = New-Object System.Net.IPEndPoint ([Net.IPAddress]::Any), 0
        $null = $udp.Receive([ref]$ep)
        $sw.Stop()
        return [int]$sw.ElapsedMilliseconds
    } catch { return 9999 }
    finally { if($udp){ try { $udp.Close() } catch {} } }
}
function Test-TcpConnect {
    param([string]$HostName,[int]$Port,[int]$TimeoutMs = 300)
    $c = $null
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $ar = $c.BeginConnect($HostName, $Port, $null, $null)
        if($ar.AsyncWaitHandle.WaitOne($TimeoutMs) -and $c.Connected){ return $true }
        return $false
    } catch { return $false }
    finally { if($c){ try { $c.Close() } catch {} } }
}
# 系统代理是否存活：回环地址查本地监听；非回环 host:port 做 300ms TCP 连通测试；没有 host:port 可测时按“未知=存活”保守处理
function Test-ProxyAlive {
    param($ProxyString,[int]$TimeoutMs = 300)
    if(-not $ProxyString){ return $false }
    $targets = @([regex]::Matches([string]$ProxyString,'([A-Za-z0-9\.\-]+|\[[0-9A-Fa-f:]+\]):(\d+)') | ForEach-Object { @{ Host = $_.Groups[1].Value.Trim('['); Port = [int]$_.Groups[2].Value } })
    if($targets.Count -eq 0){ return $true }
    foreach($t in $targets){
        if($t.Host -in @('127.0.0.1','localhost','::1')){
            if(Get-NetTCPConnection -State Listen -LocalPort $t.Port -ErrorAction SilentlyContinue){ return $true }
        } else {
            if(Test-TcpConnect $t.Host $t.Port $TimeoutMs){ return $true }
        }
    }
    return $false
}
# 纯函数：从进程对象列表挑出“用户正在使用的梯子进程”——排除 Session 0 服务进程与名称含 service / 以 svc 结尾的进程
function Get-LadderProcessHits {
    param($Processes, [string]$Pattern = $script:LadderProcessPattern)
    $names = @(); $services = @()
    foreach($pr in @($Processes)){
        if(-not $pr){ continue }
        $pp = $pr.PSObject.Properties
        if(-not $pp['ProcessName']){ continue }
        $pn = [string]$pr.ProcessName
        if(-not $pn -or ($pn -notmatch $Pattern)){ continue }
        $sid = $null; if($pp['SessionId']){ $sid = $pr.SessionId }
        $isService = [bool]($pn -match '(?i)(service|svc$)') -or ($null -ne $sid -and [int]$sid -eq 0)
        if($isService){ $services += $pn; continue }
        $names += $pn
    }
    return @{ Names = @($names | Sort-Object -Unique); Services = @($services | Sort-Object -Unique) }
}
function Get-LadderProcesses {
    $list = @()
    try { $list = @(Get-Process -ErrorAction SilentlyContinue) } catch { $list = @() }
    return (Get-LadderProcessHits -Processes $list)
}
function Get-LadderListeners {
    $hits = @()
    try {
        $conns = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { ($script:LadderPorts -contains $_.LocalPort) -and ($_.LocalAddress -in @('127.0.0.1','0.0.0.0','::','::1')) })
        foreach($c in $conns){
            $pn = '?'
            try { $pr = Get-Process -Id $c.OwningProcess -ErrorAction Stop; if($pr){ $pn = $pr.ProcessName } } catch {}
            $hits += ($pn + ':' + $c.LocalPort)
        }
    } catch {}
    return @($hits | Sort-Object -Unique)
}
# 纯函数：综合“存活的系统代理 / 非服务梯子进程 / 梯子监听端口”判定梯子是否在运行（常驻后台服务不计入）
function Test-LadderRunning {
    param([bool]$ProxyAlive = $false,[string[]]$Processes = @(),[string[]]$Listeners = @(),[string]$ProxyString = '')
    $reasons = @()
    if($ProxyAlive){ $reasons += ('系统代理存活 ' + $ProxyString) }
    if(@($Processes).Count){ $reasons += ('梯子进程 ' + (@($Processes) -join ',')) }
    if(@($Listeners).Count){ $reasons += ('梯子端口 ' + (@($Listeners) -join ',')) }
    return @{ Running = ($reasons.Count -gt 0); Reason = ($reasons -join '；'); Processes = @($Processes); Listeners = @($Listeners) }
}
# 梯子是否仍在运行（结果缓存）；Services 为仅存在的后台服务（不计入 Running）
function Get-LadderState {
    if($script:Ladder){ return $script:Ladder }
    $ps = Get-RegValue $script:InternetSettings 'ProxyServer'
    $pe = Get-RegValue $script:InternetSettings 'ProxyEnable'
    $alive = $false
    if($pe -eq 1){ $alive = [bool](Test-ProxyAlive $ps) }
    $hits = Get-LadderProcesses
    $lis = @(Get-LadderListeners)
    $st = Test-LadderRunning -ProxyAlive $alive -Processes $hits.Names -Listeners $lis -ProxyString ([string]$ps)
    $st['Services'] = $hits.Services
    $script:Ladder = $st
    return $script:Ladder
}
function Wait-AdapterDown {
    param([string]$Name,[int]$TimeoutMs = 4000)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $ad = Get-NetAdapter -Name $Name -ErrorAction SilentlyContinue
    while($ad -and $ad.Status -eq 'Up' -and $sw.ElapsedMilliseconds -lt $TimeoutMs){
        Start-Sleep -Milliseconds 300
        $ad = Get-NetAdapter -Name $Name -ErrorAction SilentlyContinue
    }
    return $ad
}
# 远程桌面会话（SESSIONNAME 含 rdp，或 3389 有已建立连接）——深度修复时不能重载网卡
function Test-RemoteSession {
    param([string]$SessionName = $env:SESSIONNAME)
    if($SessionName -match '(?i)rdp'){ return $true }
    try { if(@(Get-NetTCPConnection -LocalPort 3389 -State Established -ErrorAction SilentlyContinue).Count){ return $true } } catch {}
    return $false
}
# 网卡重载后等待网络恢复：至少等 MinWaitSec，最多 TimeoutSec，直到存在 Up 网卡上的默认路由
function Wait-NetworkReady {
    param([int]$MinWaitSec = 5,[int]$TimeoutSec = 60,[string[]]$AdapterNames = @())
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Start-Sleep -Seconds $MinWaitSec
    $renewed = $false; $lastProgress = -100
    while($true){
        $def = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
        $ready = $false
        foreach($d in $def){
            $ad = Get-NetAdapter -InterfaceIndex $d.InterfaceIndex -ErrorAction SilentlyContinue
            if($ad -and $ad.Status -eq 'Up'){
                # 必须拿到非 APIPA(169.254.x) 的 IPv4，否则 Wi-Fi 刚连上但 DHCP 还没完成，验证会误报
                $ip = @(Get-NetIPAddress -InterfaceIndex $d.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '0.0.0.0' })
                if($ip.Count -gt 0){ $ready = $true }
            }
        }
        if($ready){ return $true }
        $el = [int]$sw.Elapsed.TotalSeconds
        if($el -ge $TimeoutSec){ return $false }
        if(-not $renewed -and $el -ge 20 -and $AdapterNames.Count -gt 0){
            $renewed = $true
            foreach($an in $AdapterNames){ Inf ("  等待 20 秒仍未拿到 IPv4，尝试 DHCP 续租 " + $an); [void](Run 'ipconfig' @('/renew', $an)) }
        }
        if(($el - $lastProgress) -ge 10){ $lastProgress = $el; Inf ("  等待网络恢复…已等待 " + $el + " 秒（Wi-Fi 重连 + DHCP 通常需要 10–60 秒）") }
        Start-Sleep -Seconds 1
    }
}
# 纯函数：按 netsh reset 的输出内容判定是否成功（退出码不可靠）。成功标记：OK / Successfully（含 netsh 自身拼错的 Sucessfully）/ 成功；出现 failed / 失败则判失败
function Test-NetshOutput {
    param([string]$Text)
    $t = [string]$Text
    $good = [bool]($t -match '(?i)\bOK\b|Succ?essfully|成功')
    $bad  = [bool]($t -match '(?i)\bfailed\b|失败')
    return ($good -and -not $bad)
}
# 纯函数：网络恢复中（网卡刚重载）时，把“不可达 / 缺失”类 FAIL 降为 WARN 并追加后缀；非恢复状态原样返回
function ConvertTo-RecoveringFinding {
    param([string]$Status,[string]$Detail,[string]$Advice,[bool]$Recovering,[string]$Suffix = '（网络恢复中）')
    if(-not $Recovering){ return @{ Status = $Status; Detail = $Detail; Advice = $Advice } }
    if($Status -eq 'FAIL'){ return @{ Status = 'WARN'; Detail = ($Detail + $Suffix); Advice = '1–2 分钟后重新诊断' } }
    return @{ Status = $Status; Detail = $Detail; Advice = $Advice }
}
# 重启服务：Stop-Service / Start-Service 只作用于目标服务（不用 -Force 连带停止依赖服务），整体 TimeoutSec 超时（Start-Job + Wait-Job -Timeout，超时 Stop-Job）。返回 @{Ok;Reason}
function Restart-ServiceWithTimeout {
    param([string]$Name,[int]$TimeoutSec = 8)
    $job = Start-Job -ArgumentList @($Name, $TimeoutSec) -ScriptBlock {
        param($svcName,$tsec)
        try {
            $svc = Get-Service -Name $svcName -ErrorAction Stop
            if($svc.Status -ne 'Stopped'){ Stop-Service -Name $svcName -ErrorAction Stop }
            $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds($tsec))
            Start-Service -Name $svcName -ErrorAction Stop
            $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds($tsec))
            return 'OK'
        } catch { return ('ERR: ' + $_.Exception.Message) }
    }
    try {
        if(-not (Wait-Job $job -Timeout $TimeoutSec)){ Stop-Job $job -ErrorAction SilentlyContinue; return @{ Ok = $false; Reason = ('超时 ' + $TimeoutSec + ' 秒未完成') } }
        $out = @(Receive-Job $job -ErrorAction SilentlyContinue)
        $txt = (@($out) | ForEach-Object { [string]$_ }) -join ' '
        if($txt -eq 'OK'){ return @{ Ok = $true; Reason = '' } }
        return @{ Ok = $false; Reason = $txt }
    } finally { Remove-Job $job -Force -ErrorAction SilentlyContinue }
}
# 验证阶段的失败输出：网络恢复中用琥珀 WARN（暂无法验证），否则红色 FAIL
function Write-VerifyFail {
    param([string]$Message)
    if($script:NetRecovering){ Wr ($Message + '（网络恢复中，暂无法验证，1–2 分钟后复查）') } else { Bad $Message }
}
function Invoke-WinInetRefresh {
    try {
        Add-Type -Namespace Win32 -Name Inet -MemberDefinition '[DllImport("wininet.dll", SetLastError=true)] public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);' -ErrorAction SilentlyContinue
        [Win32.Inet]::InternetSetOption([IntPtr]::Zero,39,[IntPtr]::Zero,0) | Out-Null   # SETTINGS_CHANGED
        [Win32.Inet]::InternetSetOption([IntPtr]::Zero,37,[IntPtr]::Zero,0) | Out-Null   # REFRESH
    } catch { Wr ("刷新 WinINET 失败: " + $_.Exception.Message) }
}
function Parse-WinHttpText {
    param([string]$Text)
    $t = [string]$Text -replace '\s+',' '
    $proxy = ''; $bypass = ''
    $mp = [regex]::Match($t,'(?:Proxy Server\(s\)|代理服务器)\s*[:：]\s*(\S+)')
    if($mp.Success){ $proxy = $mp.Groups[1].Value }
    $mb = [regex]::Match($t,'(?:Bypass List|绕过列表)\s*[:：]\s*(.+?)\s*$')
    if($mb.Success){ $bypass = $mb.Groups[1].Value.Trim() }
    if($proxy){ return @{ Mode = 'proxy'; Proxy = $proxy; Bypass = $bypass } }
    return @{ Mode = 'direct'; Proxy = ''; Bypass = '' }
}

function Show-Banner {
    Write-Host ''
    Write-Host '  ╔══════════════════════════════════════════════════╗' -ForegroundColor Cyan
    Write-Host ('  ║  NetFix · 梯子残留网络一键修复  v' + $script:EngineVersion + ' (免重启)    ║') -ForegroundColor Cyan
    Write-Host '  ╚══════════════════════════════════════════════════╝' -ForegroundColor Cyan
    $mode = '修复'; if($Diag){ $mode = '仅诊断' } elseif($DryRun){ $mode = '演练(不修改)' } elseif($BackupOnly){ $mode = '仅备份' }
    $deepTxt = '否'; if($Deep){ $deepTxt = '是' }
    $adm  = '否'; if($script:IsAdmin){ $adm = '是' }
    Inf ("模式: $mode   深度: $deepTxt   管理员: $adm   时间: $script:Ts")
    $opts = @()
    foreach($o in @(@('ResetDns',$ResetDns),@('DisableTun',$DisableTun),@('Renew',$Renew),@('ResetIpv6',$ResetIpv6),@('NoReload',$NoReload))){ if($o[1]){ $opts += ('-' + $o[0]) } }
    if($opts.Count){ Inf ('选项: ' + ($opts -join ' ')) }
    if($DryRun){ Inf '演练模式：只打印将要执行的操作，不写注册表/不改 DNS/不重载网卡/不备份/不写日志' }
    if(-not $IsAdmin){ Inf '非管理员运行：需要提权的步骤会标注“跳过(需管理员)”并在结尾汇总' }
    if(-not $Diag -and -not $BackupOnly){ Wr '运行前请先退出所有梯子/代理/抓包/加速器，否则活跃路由与虚拟网卡会被保留不动' }
}

function New-Backup {
    if($script:DryRun){ Inf '演练模式：不写备份'; return $null }
    if($SkipBackup){ Inf '已跳过备份 (-SkipBackup)'; return $null }
    $dir = Join-Path $BackupRoot ("backup-" + $script:Ts)
    try { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null } catch { Wr ("备份目录不可写，跳过备份: " + $dir); return $null }
    Inf ("备份目录: " + $dir)
    $regFile = Join-Path $dir 'Internet-Settings.reg'
    try { & reg.exe export 'HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings' $regFile /y 2>&1 | Out-Null } catch {}
    if(-not (Test-Path $regFile)){ Wr 'Internet Settings 注册表导出失败（-Restore 将无法恢复系统代理/PAC）' }
    $whText = ((& netsh.exe winhttp show proxy 2>&1) -join "`n")
    try { $whText | Set-Content (Join-Path $dir 'winhttp-proxy.txt') -Encoding UTF8 } catch {}
    try { (Parse-WinHttpText $whText) | ConvertTo-Json -Compress | Set-Content (Join-Path $dir 'winhttp.json') -Encoding UTF8 } catch {}
    try {
        Get-DnsClientServerAddress -ErrorAction Stop |
            Select-Object InterfaceAlias,InterfaceIndex,@{n='AF';e={[string]$_.AddressFamily}},@{n='Servers';e={(@($_.ServerAddresses | Where-Object { $_ }) -join ',')}} |
            ConvertTo-Json -Depth 3 | Set-Content (Join-Path $dir 'dns.json') -Encoding UTF8
    } catch { Wr 'DNS 配置备份失败' }
    try { Copy-Item (Join-Path $env:SystemRoot 'System32\drivers\etc\hosts') (Join-Path $dir 'hosts.bak') -Force -ErrorAction Stop } catch { Wr 'hosts 备份失败' }
    try { & route.exe print 2>&1 | Set-Content (Join-Path $dir 'route-print.txt') -Encoding UTF8 } catch {}
    # portproxy：保存 netsh dump 原文（回滚用 netsh exec），ASCII 以免 BOM 干扰 netsh
    try { & netsh.exe interface portproxy dump 2>&1 | Set-Content (Join-Path $dir 'portproxy.nsh') -Encoding ASCII } catch {}
    try { & netsh.exe winsock show catalog 2>&1 | Set-Content (Join-Path $dir 'winsock-catalog.txt') -Encoding UTF8 } catch {}
    # 代理环境变量（用户级 / 系统级的原值）
    try {
        $envList = @()
        foreach($n in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','FTP_PROXY','http_proxy','https_proxy','all_proxy','ftp_proxy'){
            $uv = [Environment]::GetEnvironmentVariable($n,'User'); $mv = [Environment]::GetEnvironmentVariable($n,'Machine')
            if($uv -or $mv){ $envList += [pscustomobject]@{ Name = $n; User = [string]$uv; Machine = [string]$mv } }
        }
        ConvertTo-Json -InputObject @($envList) -Depth 3 | Set-Content (Join-Path $dir 'env-proxy.json') -Encoding UTF8
    } catch { Wr '代理环境变量备份失败' }
    # NRPT 规则（回滚用 Add-DnsClientNrptRule 重建）
    try {
        $nr = @(); try { $nr = @(Get-DnsClientNrptRule -ErrorAction Stop) } catch { $nr = @() }
        $nrList = @($nr | Select-Object Namespace,NameServers,Comment)
        ConvertTo-Json -InputObject @($nrList) -Depth 3 | Set-Content (Join-Path $dir 'nrpt.json') -Encoding UTF8
    } catch { Wr 'NRPT 备份失败' }
    return $dir
}

# 诊断（只读）。-Quiet：静默模式，不打印诊断行，只把结果写入 $script:FindingTarget（修复后复检用）
function Invoke-Diagnose {
    param([switch]$Quiet)
    Step '1/3  诊断（只读）'
    $isPath = $script:InternetSettings
    if(-not $script:IsAdmin){ AddFinding '运行权限' 'WARN' '非管理员运行' '以管理员身份重跑可执行 WinHTTP/DNS/路由/服务等提权步骤' }

    # ---- 系统代理 WinINET ----
    $ps = Get-RegValue $isPath 'ProxyServer'; $pe = Get-RegValue $isPath 'ProxyEnable'; $pac = Get-RegValue $isPath 'AutoConfigURL'
    if($pe -eq 1){
        if(Test-ProxyAlive $ps){ Wr ("系统代理开启，指向存活端口 " + $ps + "（梯子可能还在跑）"); AddFinding '系统代理(WinINET)' 'WARN' ("ProxyEnable=1 -> " + $ps) '退出梯子后再修复' }
        else { Bad ("系统代理指向已退出的端口 " + $ps + " —— 换梯子/断网的头号原因"); AddFinding '系统代理(WinINET)' 'FAIL' ("ProxyEnable=1 -> " + $ps) '关闭代理并刷新 WinINET' }
    } elseif($ps){
        Wr ("代理已关但残留 ProxyServer=" + $ps + "（部分软件读它，导致网慢）"); AddFinding '系统代理(WinINET)' 'WARN' ("ProxyEnable=0 但残留 " + $ps) '清空 ProxyServer'
    } else { Ok '系统代理干净'; AddFinding '系统代理(WinINET)' 'OK' '未设置' '' }
    if($pac){
        $dead = ''
        if($pac -match '^https?://(127\.0\.0\.1|localhost):(\d+)'){
            $pacPort = [int]$Matches[2]
            if(-not (Get-NetTCPConnection -State Listen -LocalPort $pacPort -ErrorAction SilentlyContinue)){ $dead = '（本地端口 ' + $pacPort + ' 已关闭，属残留）' }
        }
        Bad ("残留 PAC 自动配置脚本: " + $pac + $dead); AddFinding 'PAC 自动配置' 'FAIL' ($pac + $dead) '删除 AutoConfigURL（修复时自动）'
    }
    else { Ok '无 PAC 脚本'; AddFinding 'PAC 自动配置' 'OK' '无' '' }

    # ---- WinHTTP ----
    $wh = ((& netsh.exe winhttp show proxy 2>&1) -join ' ') -replace '\s+',' '
    if($wh -match 'Direct Access|直接访问'){ Ok 'WinHTTP 代理: 直接访问'; AddFinding 'WinHTTP 代理' 'OK' '直接访问' '' }
    else { Bad ("WinHTTP 代理残留: " + $wh.Trim()); AddFinding 'WinHTTP 代理' 'FAIL' $wh.Trim() 'netsh winhttp reset proxy' }

    # ---- 代理环境变量 ----
    $envNames = 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','FTP_PROXY','http_proxy','https_proxy','all_proxy','ftp_proxy'
    $badEnv = @()
    foreach($n in $envNames){
        if([Environment]::GetEnvironmentVariable($n,'User') -or [Environment]::GetEnvironmentVariable($n,'Machine') -or (Get-Item ("Env:" + $n) -ErrorAction SilentlyContinue)){ $badEnv += $n }
    }
    if($badEnv.Count){ Bad ("代理环境变量残留: " + ($badEnv -join ', ')); AddFinding '代理环境变量' 'WARN' ($badEnv -join ',') '删除 HTTP(S)_PROXY / ALL_PROXY' }
    else { Ok '无代理环境变量'; AddFinding '代理环境变量' 'OK' '无' '' }

    # ---- 梯子进程 / 端口 ----
    $lad = Get-LadderState
    if($lad.Running){
        Wr ("检测到梯子仍在运行: " + $lad.Reason + " —— 先退出梯子，否则活跃路由/虚拟网卡会被保留")
        AddFinding '梯子进程/端口' 'WARN' $lad.Reason '退出所有梯子后重新运行'
    } elseif($lad.Services.Count){
        Inf ("发现梯子后台服务 " + ($lad.Services -join ',') + "（常驻服务进程，不代表梯子正在使用，不计为运行）")
        AddFinding '梯子进程/端口' 'OK' ('仅后台服务 ' + ($lad.Services -join ',')) '后台服务不计为梯子运行'
    } else { Ok '未发现运行中的梯子进程/端口'; AddFinding '梯子进程/端口' 'OK' '无' '' }
    if(Test-RemoteSession){ Inf '当前为远程桌面会话：-Deep 深度修复将跳过网卡重载（避免切断远程连接）'; AddFinding '远程会话' 'INFO' 'RDP 会话' '-Deep 不重载网卡' }

    # ---- DNS ----
    foreach($a in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })){
        $dl = @(Get-DnsClientServerAddress -InterfaceIndex $a.IfIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)
        if($dl.Count -eq 0){ continue }
        $srv = @($dl[0].ServerAddresses | Where-Object { $_ })
        if(-not ($srv.Count)){ Inf ("网卡 " + $a.Name + " DNS = 自动获取(DHCP)"); AddFinding ("DNS " + $a.Name) 'OK' '自动获取' ''; continue }
        $badSrv = @($srv | Where-Object { $_ -match $script:BadDnsPattern })
        if($badSrv.Count){
            Bad ("网卡 " + $a.Name + " 的 DNS 指向梯子内网地址 " + ($badSrv -join ',') + "（梯子退出后全部解析失败）")
            AddFinding ("DNS " + $a.Name) 'FAIL' ($srv -join ',') '重置为自动获取'
        } else {
            $lat = Measure-DnsLatency $srv[0]
            if($lat -ge 3000){
                $rf = ConvertTo-RecoveringFinding 'FAIL' (($srv -join ',') + ' (不可达)') '重置为自动获取' ([bool]$script:NetRecovering)
                if($rf.Status -eq 'WARN'){ Wr ("网卡 " + $a.Name + " DNS " + ($srv -join ',') + " 不可达（" + $lat + "ms 无响应）（网络恢复中，稍后重新诊断）") }
                else { Bad ("网卡 " + $a.Name + " DNS " + ($srv -join ',') + " 不可达（" + $lat + "ms 无响应）") }
                AddFinding ("DNS " + $a.Name) $rf.Status $rf.Detail $rf.Advice
            }
            elseif($lat -gt 1200){ Wr ("网卡 " + $a.Name + " DNS " + ($srv -join ',') + " 响应慢 " + $lat + "ms（网慢来源）"); AddFinding ("DNS " + $a.Name) 'WARN' (($srv -join ',') + ' (' + $lat + 'ms)') '换更快的 DNS 或重置' }
            else { Ok ("网卡 " + $a.Name + " DNS " + ($srv -join ',') + " (" + $lat + "ms)"); AddFinding ("DNS " + $a.Name) 'OK' (($srv -join ',') + ' (' + $lat + 'ms)') '' }
        }
    }

    # ---- 路由 ----
    $r1 = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/1' -ErrorAction SilentlyContinue)
    $r2 = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '128.0.0.0/1' -ErrorAction SilentlyContinue)
    $ov = @($r1) + @($r2)
    if($ov.Count){
        $act = @(); $deadR = @()
        foreach($x in $ov){
            $ad = Get-NetAdapter -InterfaceIndex $x.InterfaceIndex -ErrorAction SilentlyContinue
            if($ad -and $ad.Status -eq 'Up'){ $act += ($x.DestinationPrefix + '@' + $ad.Name) } else { $deadR += ($x.DestinationPrefix + '@if' + $x.InterfaceIndex) }
        }
        if($act.Count){
            Wr ("TUN 覆盖路由仍在活动网卡上: " + ($act -join ',') + "（梯子在跑，修复时会保留）")
            AddFinding 'TUN 覆盖路由' 'WARN' ($act -join ';') '退出梯子；若梯子已退出仍显示活动，用 -DisableTun 禁用后清理'
        }
        if($deadR.Count){
            Bad ("发现 TUN 覆盖路由（所在网卡已断开）: " + ($deadR -join ',') + " —— 全部流量被抢到失效的虚拟网卡，这就是「换梯子不通、重启才好」")
            if($act.Count){ AddFinding 'TUN 覆盖路由(残留)' 'FAIL' ($deadR -join ';') '删除这两条路由（修复时自动）' }
            else { AddFinding 'TUN 覆盖路由' 'FAIL' ($deadR -join ';') '删除这两条路由（修复时自动）' }
        }
    } else { Ok '无 TUN 覆盖路由'; AddFinding 'TUN 覆盖路由' 'OK' '无' '' }
    $fake = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -like '198.18.*' -or $_.DestinationPrefix -like '198.19.*' -or $_.NextHop -like '198.18.*' })
    if($fake.Count){ Bad ("fake-ip(198.18.x) 残留路由 " + $fake.Count + " 条"); AddFinding 'fake-ip 路由' 'WARN' (($fake | ForEach-Object { $_.DestinationPrefix }) -join ',') '删除' }
    $defaults = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
    if(-not ($defaults.Count)){
        $rf = ConvertTo-RecoveringFinding 'FAIL' '无' '检查网卡 / DHCP / -Renew' ([bool]$script:NetRecovering)
        if($rf.Status -eq 'WARN'){ Wr ('没有默认路由（网络恢复中，稍后重新诊断）') } else { Bad '没有默认路由！' }
        AddFinding '默认路由' $rf.Status $rf.Detail $rf.Advice
    }
    else {
        $dead = @()
        foreach($d in $defaults){ $ad = Get-NetAdapter -InterfaceIndex $d.InterfaceIndex -ErrorAction SilentlyContinue; if(-not $ad -or $ad.Status -ne 'Up'){ $dead += $d.InterfaceAlias } }
        if($dead.Count){
            $rf = ConvertTo-RecoveringFinding 'FAIL' ($dead -join ',') '删除死路由' ([bool]$script:NetRecovering)
            if($rf.Status -eq 'WARN'){ Wr ("默认路由暂绑在未就绪的网卡上: " + ($dead -join ',') + "（网络恢复中，稍后重新诊断）") } else { Bad ("默认路由绑在已断开的网卡: " + ($dead -join ',')) }
            AddFinding '默认路由' $rf.Status $rf.Detail $rf.Advice
        }
        else { Ok ("默认路由 " + $defaults.Count + " 条，走 " + (($defaults | ForEach-Object { $_.InterfaceAlias }) -join ',')); AddFinding '默认路由' 'OK' (($defaults | ForEach-Object { $_.InterfaceAlias }) -join ',') '' }
    }

    # ---- 虚拟网卡 ----
    $tuns = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { Test-TunAdapter $_ })
    if($tuns.Count){
        $upTuns = @($tuns | Where-Object { $_.Status -eq 'Up' })
        if($upTuns.Count){ Wr ("残留活动虚拟网卡: " + (($upTuns | ForEach-Object { $_.Name + '(' + $_.InterfaceDescription + ')' }) -join ', ')); AddFinding 'TUN/TAP 虚拟网卡' 'WARN' (($upTuns | ForEach-Object { $_.Name }) -join ',') '梯子已关时用 -DisableTun 禁用' }
        else { Inf ("虚拟网卡存在但未启用 (" + $tuns.Count + " 个)"); AddFinding 'TUN/TAP 虚拟网卡' 'OK' ('未启用 ' + $tuns.Count + ' 个') '' }
    } else { Ok '无虚拟网卡残留'; AddFinding 'TUN/TAP 虚拟网卡' 'OK' '无' '' }

    # ---- Hyper-V / WSL vEthernet（只提示）----
    $veth = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'vEthernet*' -or $_.InterfaceDescription -match 'Hyper-V|Virtual Ethernet|WSL|Virtual Switch' })
    if($veth.Count){
        $vinfo = @($veth | ForEach-Object { $_.Name + '[' + $_.Status + ']' })
        Inf ("Hyper-V/WSL 虚拟网卡: " + ($vinfo -join ', ') + " —— 若「无 Internet」图标指这些网卡属正常，不影响物理网卡上网")
        AddFinding 'Hyper-V/WSL 虚拟网卡' 'INFO' ($vinfo -join ', ') '正常现象，勿禁用；物理网卡也显示无 Internet 时修复会重启 NlaSvc'
    } else { Ok '无 Hyper-V/WSL 虚拟网卡'; AddFinding 'Hyper-V/WSL 虚拟网卡' 'OK' '无' '' }

    # ---- Winsock LSP 目录（只提示不删）----
    $catLines = @()
    try { $catLines = @(& netsh.exe winsock show catalog 2>&1) } catch { $catLines = @() }
    $paths = @($catLines | Where-Object { $_ -match '(提供程序路径|Provider Path)\s*[:：]' } | ForEach-Object { (($_ -replace '^\s*(?:提供程序路径|Provider Path)\s*[:：]\s*','') -replace '^\s+|\s+$','') })
    if($paths.Count -eq 0){ Inf 'Winsock 目录不可读'; AddFinding 'Winsock LSP 目录' 'INFO' '不可读' '' }
    else {
        $sysDir = ([Environment]::GetFolderPath('System')).TrimEnd('\').ToLowerInvariant()
        $wowDir = (Join-Path $env:SystemRoot 'SysWOW64').TrimEnd('\').ToLowerInvariant()
        $nonMs = @($paths | Where-Object { $xp = [Environment]::ExpandEnvironmentVariables([string]$_).ToLowerInvariant(); -not ($xp.StartsWith($sysDir + '\') -or $xp.StartsWith($wowDir + '\')) })
        if($nonMs.Count){
            Wr ("Winsock 目录含 " + $nonMs.Count + " 个非系统目录条目（可能是加速器/VPN/抓包驱动残留）: " + (($nonMs | Select-Object -First 3) -join '; '))
            AddFinding 'Winsock LSP 目录' 'WARN' (($nonMs | Select-Object -First 3) -join '; ') '只提示不删除；确认无用后用 -Deep（netsh winsock reset）重建'
        }
        else { Ok ("Winsock 目录正常（" + $paths.Count + " 个条目均为系统组件）"); AddFinding 'Winsock LSP 目录' 'OK' ($paths.Count.ToString() + ' 个系统条目') '' }
    }

    # ---- IPv6 ----
    $v6dis = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' 'DisabledComponents'
    if($null -ne $v6dis -and (([int]$v6dis -band 0xFF) -ne 0)){ Inf ("IPv6 已被系统策略限制/禁用 (DisabledComponents=" + $v6dis + "，0xFF 为完全禁用)"); AddFinding 'IPv6' 'INFO' ('DisabledComponents=' + $v6dis) '按需调整' }
    else {
        $v6def = @(Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)
        if($v6def.Count -eq 0){ Inf '无 IPv6 默认路由（纯 IPv4 环境，跳过 IPv6 探测）'; AddFinding 'IPv6' 'OK' '未启用 IPv6' '' }
        else {
            $pr = Invoke-BoundedProcess 'ping.exe' @('-6','-n','1','-w','800','2400:3200::1') 3000
            if($pr.TimedOut){ Wr 'IPv6 ping 3 秒无返回，疑似 IPv6 假死'; AddFinding 'IPv6' 'WARN' '有 IPv6 默认路由但 ping 2400:3200::1 超时' '用 -ResetIpv6 重置' }
            elseif($pr.Ok){ Ok 'IPv6 可达 (2400:3200::1)'; AddFinding 'IPv6' 'OK' '可达' '' }
            else { Wr 'IPv6 有默认路由但 ping 不通（可能假死或运营商无 IPv6）'; AddFinding 'IPv6' 'WARN' 'ping 2400:3200::1 失败' '网页时好时坏可试 -ResetIpv6' }
        }
    }

    # ---- portproxy / NRPT / NCSI ----
    $pp = ((& netsh.exe interface portproxy show all 2>&1) -join ' ')
    if($pp -match '\d+\.\d+\.\d+\.\d+'){ Wr '存在 netsh portproxy 转发规则'; AddFinding 'portproxy' 'WARN' '有规则' 'netsh interface portproxy reset' }
    else { Ok '无 portproxy 规则'; AddFinding 'portproxy' 'OK' '无' '' }
    try {
        $nrpt = @(Get-DnsClientNrptRule -ErrorAction Stop)
        if($nrpt.Count){ Bad ("NRPT DNS 策略残留 " + $nrpt.Count + " 条"); AddFinding 'NRPT 策略' 'FAIL' ($nrpt.Count + ' 条') '清理' }
        else { Ok '无 NRPT 残留'; AddFinding 'NRPT 策略' 'OK' '无' '' }
    } catch { Inf 'NRPT 不可读（旧系统）'; AddFinding 'NRPT 策略' 'OK' '不可读' '' }
    $ncsi = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet' 'EnableActiveProbing'
    if($null -ne $ncsi -and $ncsi -eq 0){ Wr 'NCSI 主动探测被关闭（任务栏会显示“无 Internet”）'; AddFinding 'NCSI' 'WARN' 'EnableActiveProbing=0' '打开' }
    else { Ok 'NCSI 正常'; AddFinding 'NCSI' 'OK' '开启' '' }

    # ---- hosts ----
    $h = $null
    try { $h = @([IO.File]::ReadAllLines((Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'), [Text.Encoding]::UTF8)) } catch { $h = $null }
    $map = @(); if($null -ne $h){ $map = @($h | Where-Object { $_ -notmatch '^\s*#' -and $_ -notmatch '^\s*$' }) }
    $susp = @($map | Where-Object { $_ -match '^\s*(?:\d{1,3}\.){3}\d{1,3}\s+\S+' -and $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+(localhost|localhost\.localdomain)\s*$' })
    if($susp.Count){
        Wr ("hosts 有 " + $susp.Count + " 条自定义映射（默认保留，不动用户配置）")
        $disp = @($susp | Select-Object -First 3 | ForEach-Object { (($_ -replace '[^\x20-\x7E]','') -replace '\s+',' ').Trim() })
        AddFinding 'hosts' 'INFO' ($disp -join ' | ') '默认不清'
    }
    elseif($null -eq $h){ Inf 'hosts 文件无法读取'; AddFinding 'hosts' 'INFO' '无法读取' '' }
    else { Ok 'hosts 干净'; AddFinding 'hosts' 'OK' '干净' '' }

    # ---- 连通性 ----
    $okDns = $false; $okHttp = $false
    try { $t = [Net.Dns]::GetHostAddressesAsync('www.baidu.com'); if($t.Wait(4000) -and $t.Result.Length -gt 0){ $okDns = $true } } catch {}
    try { $r = Invoke-WebRequest -Uri 'http://connect.rom.miui.com/generate_204' -UseBasicParsing -TimeoutSec 8 -ErrorAction Stop; if($r.StatusCode -eq 204){ $okHttp = $true } } catch {}
    if($okDns -and $okHttp){ Ok '当前网络：DNS 解析 + HTTP 均通'; AddFinding '连通性' 'OK' 'DNS+HTTP 通' '' }
    elseif($okDns){ Wr 'DNS 通但 HTTP 不通（多半是代理残留）'; AddFinding '连通性' 'WARN' 'DNS 通 / HTTP 不通' '修复代理' }
    elseif($okHttp){ Wr 'HTTP 通但本机 DNS 失败（解析慢/失败 → 网慢）'; AddFinding '连通性' 'WARN' 'HTTP 通 / DNS 失败' '修复 DNS' }
    elseif($script:NetRecovering){ Wr '网络仍在恢复中（网卡刚重载）：暂时无法确认连通性，请 1–2 分钟后再诊断'; AddFinding '连通性' 'WARN' '网络恢复中（网卡刚重载）' '1–2 分钟后重新诊断' }
    else { Bad '当前完全无法上网'; AddFinding '连通性' 'FAIL' 'DNS+HTTP 均不通' '执行修复' }
}

function Invoke-Repair {
    Step '2/3  修复'
    $isPath = $script:InternetSettings
    $lad = Get-LadderState

    Inf '→ 关闭系统代理，清理残留字段'
    [void](Invoke-Step '关闭系统代理' 'ProxyEnable=0，删除 ProxyServer/AutoConfigURL/ProxyOverride' -Body {
        $ok1 = Set-RegVal $isPath 'ProxyEnable' 0 'DWord'
        $ok2 = Remove-RegVal $isPath 'ProxyServer'
        $ok3 = Remove-RegVal $isPath 'AutoConfigURL'
        $ok4 = Remove-RegVal $isPath 'ProxyOverride'
        if(-not $script:DryRun){ Invoke-WinInetRefresh }
        return ([bool]($ok1 -and $ok2 -and $ok3 -and $ok4))
    })

    Inf '→ 重置 WinHTTP 代理'
    [void](Invoke-Step 'WinHTTP 代理重置' 'netsh winhttp reset proxy' -Admin -Body { return (Run 'netsh' @('winhttp','reset','proxy')) })

    Inf '→ 清理代理环境变量'
    $envNames = 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','FTP_PROXY','http_proxy','https_proxy','all_proxy','ftp_proxy'
    $userVars = @(); $machVars = @()
    foreach($n in $envNames){
        if([Environment]::GetEnvironmentVariable($n,'User')){ $userVars += $n }
        if([Environment]::GetEnvironmentVariable($n,'Machine')){ $machVars += $n }
    }
    if($userVars.Count){ Inf ("  用户级: " + ($userVars -join ',')); [void](Invoke-Step '清理代理环境变量(用户级)' ($userVars -join ',') -Body { foreach($n in $userVars){ [Environment]::SetEnvironmentVariable($n,$null,'User') }; return $true }) }
    if($machVars.Count){ Inf ("  系统级: " + ($machVars -join ',')); [void](Invoke-Step '清理代理环境变量(系统级)' ($machVars -join ',') -Admin -Body { foreach($n in $machVars){ [Environment]::SetEnvironmentVariable($n,$null,'Machine') }; return $true }) }
    if(-not $userVars.Count -and -not $machVars.Count){ Inf '无代理环境变量残留' }
    if(-not $script:DryRun){ foreach($n in $envNames){ Remove-Item ("Env:" + $n) -ErrorAction SilentlyContinue } }

    Inf '→ 处理 DNS'
    $dnsTargets = @()
    foreach($a in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })){
        $dl = @(Get-DnsClientServerAddress -InterfaceIndex $a.IfIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)
        if($dl.Count -eq 0){ continue }
        $srv = @($dl[0].ServerAddresses | Where-Object { $_ })
        $bad = @($srv | Where-Object { $_ -match $script:BadDnsPattern })
        $slow = $false; $lat = -1
        if($srv.Count){ $lat = Measure-DnsLatency $srv[0]; $slow = ($lat -gt 1200) }
        if($ResetDns -or $bad.Count -or $slow){
            $why = ''; if($ResetDns){ $why = '-ResetDns' } elseif($bad.Count){ $why = '梯子 DNS' } else { $why = ('慢/不可达 ' + $lat + 'ms') }
            Inf ("  网卡 " + $a.Name + " DNS 重置为自动获取（原: " + ($srv -join ',') + "；" + $why + "）")
            $dnsTargets += [pscustomobject]@{ Name = $a.Name; Index = $a.IfIndex }
        }
    }
    if($dnsTargets.Count -eq 0){ Inf 'DNS 配置健康，未改动' }
    if($dnsTargets.Count){
        $dnsNames = @($dnsTargets | ForEach-Object { $_.Name }) -join ','
        [void](Invoke-Step 'DNS 重置' $dnsNames -Admin -Body {
            $n = 0
            foreach($t in $dnsTargets){
                Set-DnsClientServerAddress -InterfaceIndex $t.Index -ResetServerAddresses -ErrorAction Stop
                $n++
            }
            $script:StepNote = ($n.ToString() + ' 块网卡改回自动获取')
            return $true
        })
    }

    Inf '→ 刷新 DNS 缓存'
    [void](Invoke-Step '刷新 DNS 缓存' 'ipconfig /flushdns' -Body { return (Run 'ipconfig' @('/flushdns')) })

    Inf '→ 清理 NRPT / portproxy'
    $nrpt = @()
    try { $nrpt = @(Get-DnsClientNrptRule -ErrorAction Stop) } catch { $nrpt = @() }
    if($nrpt.Count){ [void](Invoke-Step '清理 NRPT 策略' ($nrpt.Count.ToString() + ' 条') -Admin -Body { $nrpt | Remove-DnsClientNrptRule -Force -ErrorAction Stop; return $true }) }
    $pp = ((& netsh.exe interface portproxy show all 2>&1) -join ' ')
    if($pp -match '\d+\.\d+\.\d+\.\d+'){ [void](Invoke-Step '清理 portproxy' 'netsh interface portproxy reset' -Admin -Body { return (Run 'netsh' @('interface','portproxy','reset')) }) }

    Inf '→ 处理残留虚拟网卡'
    $upTuns = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and (Test-TunAdapter $_) })
    foreach($t in $upTuns){ Inf ("  活动虚拟网卡: " + $t.Name + " (" + $t.InterfaceDescription + ")") }
    if($upTuns.Count -and $DisableTun){
        $tunNames = @($upTuns | ForEach-Object { $_.Name }) -join ','
        if($lad.Running){
            Wr ("  检测到梯子仍在运行（" + $lad.Reason + "），跳过禁用虚拟网卡，避免把正在用的梯子搞断；请先退出梯子")
            AddAction '禁用虚拟网卡' $tunNames '跳过(梯子运行中)'
        } else {
            [void](Invoke-Step '禁用虚拟网卡' $tunNames -Admin -Body {
                $done = @()
                foreach($t in $upTuns){
                    Disable-NetAdapter -Name $t.Name -Confirm:$false -ErrorAction Stop | Out-Null
                    $done += $t.Name
                    [void]$script:DisabledTuns.Add($t.Name)
                }
                $script:StepNote = ($done -join ',')
                return $true
            })
        }
    } elseif($upTuns.Count){ Wr ("  虚拟网卡 " + ((@($upTuns | ForEach-Object { $_.Name }) -join ',')) + " 仍启用；若梯子已完全退出，加 -DisableTun 禁用后再清理路由") }

    Inf '→ 清理 TUN 覆盖路由 / fake-ip 路由'
    foreach($prefix in '0.0.0.0/1','128.0.0.0/1'){
        $rs = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix $prefix -ErrorAction SilentlyContinue)
        foreach($x in $rs){
            $ad = Get-NetAdapter -InterfaceIndex $x.InterfaceIndex -ErrorAction SilentlyContinue
            $justDisabled = [bool]($ad -and ($script:DisabledTuns -contains $ad.Name))
            if($ad -and $ad.Status -eq 'Up' -and -not $justDisabled){
                Wr ("  路由 " + $prefix + " 绑定在活动网卡 " + $ad.Name + " 上 —— 梯子还在跑或网卡仍启用，已保留（退出梯子后用 -DisableTun）")
                AddAction '删除 TUN 覆盖路由' ($prefix + ' @' + $ad.Name) '跳过(网卡活动)'
                continue
            }
            if($justDisabled){ $ad = Wait-AdapterDown $ad.Name 4000 }
            if($ad -and $ad.Status -eq 'Up'){ Wr ("  网卡 " + $ad.Name + " 禁用后仍为 Up，保留路由 " + $prefix); AddAction '删除 TUN 覆盖路由' ($prefix + ' @' + $ad.Name) '跳过(网卡仍活动)'; continue }
            [void](Invoke-Step '删除 TUN 覆盖路由' ($prefix + ' (if=' + $x.InterfaceIndex + ')') -Admin -Body {
                Remove-NetRoute -DestinationPrefix $prefix -InterfaceIndex $x.InterfaceIndex -Confirm:$false -ErrorAction Stop | Out-Null
                return $true
            })
        }
    }
    $fake = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -like '198.18.*' -or $_.DestinationPrefix -like '198.19.*' -or $_.NextHop -like '198.18.*' })
    $fakeDead = @($fake | Where-Object { $fa = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue; -not ($fa -and $fa.Status -eq 'Up') })
    if($fake.Count -and $fakeDead.Count -eq 0){ Inf 'fake-ip 路由都在活动网卡上，保留' }
    elseif($fakeDead.Count){
        [void](Invoke-Step '清理 fake-ip 路由' (($fakeDead | ForEach-Object { $_.DestinationPrefix }) -join ',') -Admin -Body {
            foreach($fr in $fakeDead){ Remove-NetRoute -DestinationPrefix $fr.DestinationPrefix -InterfaceIndex $fr.InterfaceIndex -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }
            return $true
        })
    }

    Inf '→ 修复 NCSI 主动探测'
    $ncsiNow = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet' 'EnableActiveProbing'
    if($null -ne $ncsiNow -and $ncsiNow -ne 0){ Inf 'NCSI 主动探测已开启，无需改动' }
    else { [void](Invoke-Step '修复 NCSI' 'EnableActiveProbing=1' -Admin -Body { return (Set-RegVal 'HKLM:\SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet' 'EnableActiveProbing' 1 'DWord') }) }

    if($ResetIpv6){
        Inf '→ 重置 IPv6 协议栈'
        [void](Invoke-Step '重置 IPv6 协议栈' 'netsh int ipv6 reset + 重载物理网卡 ms_tcpip6 绑定' -Admin -Body {
            $ok6 = (Run 'netsh' @('int','ipv6','reset'))
            $phys6 = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and -not (Test-TunAdapter $_) })
            $n6 = 0
            foreach($a in $phys6){
                try {
                    Disable-NetAdapterBinding -Name $a.Name -ComponentID ms_tcpip6 -ErrorAction Stop | Out-Null
                    Enable-NetAdapterBinding -Name $a.Name -ComponentID ms_tcpip6 -ErrorAction Stop | Out-Null
                    $n6++
                } catch { Wr ("  " + $a.Name + " IPv6 绑定重载失败: " + $_.Exception.Message) }
            }
            $script:StepNote = ($n6.ToString() + ' 块物理网卡')
            return $ok6
        })
    }

    if($script:Deep){
        Inf '→ 深度模式：重置 Winsock / TCP-IP 栈（替代重启的核心步骤）'
        [void](Invoke-Step '重置 Winsock/TCP 栈' 'winsock / int ip / tcp / ipv4 / ipv6 reset' -Admin -Body {
            $okAll = $true
            # netsh 的 tcp/ipv4/ipv6 reset 在成功时也可能返回非 0 退出码，按输出内容判定而非退出码
            foreach($c in @(@('winsock','reset'),@('int','ip','reset'),@('int','tcp','reset'),@('int','ipv4','reset'),@('int','ipv6','reset'))){
                $label = 'netsh ' + ($c -join ' ')
                try {
                    $o = @(& netsh @c 2>&1)
                    $txt = (@($o) | ForEach-Object { [string]$_ }) -join "`n"
                    $good = (Test-NetshOutput $txt)
                    @($o) | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -and $_ -notmatch 'More help|RemoteException|^\.+$' } | Select-Object -First 3 | ForEach-Object { Inf ("      " + $_) }
                    if(-not $good){ $okAll = $false; Wr ("  " + $label + " 未见成功标记") }
                } catch { $okAll = $false; Wr ("  " + $label + " 异常: " + $_.Exception.Message) }
            }
            Inf '  netsh 提示「需要重启才能完成重置」属正常：下一步重载网卡驱动栈替代重启'
            return $okAll
        })
        if(-not $NoReload){
            Inf '→ 重载物理网卡驱动栈（免重启）'
            $phys = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and -not (Test-TunAdapter $_) })
            $physNameArr = @($phys | ForEach-Object { $_.Name })
            $physNames = $physNameArr -join ','
            if(Test-RemoteSession){
                Wr '  当前为远程桌面会话：跳过网卡重载（重载会切断远程连接）；需要重载请在本机操作台运行'
                AddAction '网卡重载（免重启）' ($physNames + '；远程会话跳过') '跳过(RDP 会话)'
            } else {
                [void](Invoke-Step '网卡重载（免重启）' $physNames -Admin -Body {
                    $n = 0
                    foreach($a in $phys){ Restart-NetAdapter -Name $a.Name -Confirm:$false -ErrorAction Stop; $n++ }
                    if($n -gt 0){
                        # 重载后至少等 5 秒、最多 60 秒，直到有 Up 网卡拿到 IPv4 且存在默认路由再进入验证（Wi-Fi 重连 + DHCP 通常 10–60 秒）
                        if(-not (Wait-NetworkReady 5 60 $physNameArr)){ $script:NetRecovering = $true; $script:StepNote = ($n.ToString() + ' 块网卡；60 秒内网络未恢复') }
                        else { $script:StepNote = ($n.ToString() + ' 块网卡，网络已恢复') }
                    }
                    return $true
                })
            }
        }
    }

    Inf '→ 重启网络服务'
    [void](Invoke-Step '重启网络服务' 'Dnscache（NlaSvc / netprofm 尽力而为）' -Admin -Body {
        # 只重启目标服务本身（不用 -Force 连带停依赖服务），每个服务 8 秒超时；Dnscache 失败要可见，NlaSvc / netprofm 受系统保护时尽力而为、不记失败
        $restarted = @(); $failed = @()
        foreach($svc in 'Dnscache','NlaSvc','netprofm'){
            $r = Restart-ServiceWithTimeout -Name $svc -TimeoutSec 8
            if($r.Ok){ $restarted += $svc }
            else {
                $failed += $svc
                if($svc -eq 'Dnscache'){ Wr ("  Dnscache 未能重启: " + $r.Reason + "（DNS 缓存可能未刷新，可稍后手动重启该服务）") }
                else { Inf ("  服务 " + $svc + " 未能重启: " + $r.Reason + "（受系统保护或被依赖服务占用，可忽略）") }
            }
        }
        $note = ''
        if($restarted.Count){ $note = ('已重启: ' + ($restarted -join ', ')) }
        if($failed -contains 'Dnscache'){ if($note){ $note += '；' }; $note += '未能重启: Dnscache' }
        if($note){ $script:StepNote = $note }
        return $true
    })

    if($Renew){
        Inf '→ DHCP 释放并续租'
        [void](Invoke-Step 'DHCP 续租' 'ipconfig /release + /renew' -Admin -Body {
            $okA = (Run 'ipconfig' @('/release')); $okB = (Run 'ipconfig' @('/renew'))
            return ([bool]($okA -and $okB))
        })
    }
}

function Invoke-Verify {
    Step '3/3  验证'
    if($script:NetRecovering){ Wr '网卡重载后 60 秒内网络尚未恢复：以下验证结果可能不准确。Wi-Fi 重连 + DHCP 通常需 10–60 秒，请 2 分钟后运行 NetFix-Diag.bat 复查；仍不通再重启电脑' }
    try {
        $t = [Net.Dns]::GetHostAddressesAsync('www.baidu.com')
        $sw = [Diagnostics.Stopwatch]::StartNew()
        if($t.Wait(5000) -and $t.Result.Length -gt 0){ $sw.Stop(); Ok ("DNS 解析 www.baidu.com 成功 (" + $sw.ElapsedMilliseconds + "ms)") } else { Write-VerifyFail 'DNS 解析失败（5 秒无结果）' }
    } catch { Write-VerifyFail 'DNS 解析失败' }
    foreach($u in 'http://connect.rom.miui.com/generate_204','https://www.baidu.com'){
        try {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $r = Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
            $sw.Stop(); Ok ("HTTP " + $u + " -> " + $r.StatusCode + " (" + $sw.ElapsedMilliseconds + "ms)")
        } catch { Write-VerifyFail ("HTTP " + $u + " 暂不可达: " + $_.Exception.Message) }
    }
}

function Restore-Backup {
    param($Dir)
    Step '回滚备份'
    if(-not $Dir -or -not (Test-Path $Dir)){ Bad ("备份不存在: " + $Dir); AddAction '回滚备份' ("备份不存在: " + $Dir) '失败'; return }
    Inf ("备份目录: " + $Dir)

    # 1) 系统代理 / PAC（HKCU 注册表导入，无需管理员）
    $reg = Join-Path $Dir 'Internet-Settings.reg'
    if(Test-Path $reg){
        [void](Invoke-Step '恢复 Internet Settings(系统代理/PAC)' ('reg import ' + $reg) -Body { return (Run 'reg' @('import',$reg)) })
        if(-not $script:DryRun){
            $pe2 = Get-RegValue $script:InternetSettings 'ProxyEnable'; $ps2 = Get-RegValue $script:InternetSettings 'ProxyServer'; $pac2 = Get-RegValue $script:InternetSettings 'AutoConfigURL'
            Inf ("  回读: ProxyEnable=" + $pe2 + " ProxyServer=" + $ps2 + " AutoConfigURL=" + $pac2)
        }
    } else { Wr '备份中没有 Internet-Settings.reg，跳过系统代理恢复' }

    # 2) WinHTTP（netsh winhttp set/reset proxy，需要管理员）
    $wh = $null
    $whj = Join-Path $Dir 'winhttp.json'
    if(Test-Path $whj){ try { $wh = Get-Content $whj -Raw | ConvertFrom-Json } catch { $wh = $null } }
    if(-not $wh){ $wht = Join-Path $Dir 'winhttp-proxy.txt'; if(Test-Path $wht){ $wh = Parse-WinHttpText (Get-Content $wht -Raw) } }
    if($wh){
        $whMode = ''; $whProxy = ''; $whBypass = ''
        if($wh.PSObject.Properties['Mode']){ $whMode = [string]$wh.Mode }
        if($wh.PSObject.Properties['Proxy']){ $whProxy = [string]$wh.Proxy }
        if($wh.PSObject.Properties['Bypass']){ $whBypass = [string]$wh.Bypass }
        $whDesc = 'WinHTTP -> '; $whArgs = @('winhttp','reset','proxy')
        if($whMode -eq 'proxy' -and $whProxy){
            $whDesc += ('代理 ' + $whProxy + $(if($whBypass){ ' 绕过 ' + $whBypass } else { '' }))
            $whArgs = @('winhttp','set','proxy',$whProxy); if($whBypass){ $whArgs += $whBypass }
        } else { $whDesc += '直接访问' }
        [void](Invoke-Step '恢复 WinHTTP 代理' $whDesc -Admin -Body { return (Run 'netsh' $whArgs) })
    } else { Inf '备份中没有 WinHTTP 信息，跳过' }

    # 2b) 代理环境变量（用户级无需管理员；系统级需要管理员）
    $envFile = Join-Path $Dir 'env-proxy.json'
    if(Test-Path $envFile){
        $elist = @(); try { $elist = @(Read-JsonArray $envFile) } catch { $elist = @(); Wr 'env-proxy.json 解析失败' }
        $euser = @($elist | Where-Object { $_ -and $_.PSObject.Properties['User'] -and ([string]$_.User) })
        $emach = @($elist | Where-Object { $_ -and $_.PSObject.Properties['Machine'] -and ([string]$_.Machine) })
        if($euser.Count){ [void](Invoke-Step '恢复代理环境变量(用户级)' ((@($euser | ForEach-Object { $_.Name + '=' + $_.User })) -join ',') -Body { foreach($e in $euser){ [Environment]::SetEnvironmentVariable([string]$e.Name,[string]$e.User,'User') }; return $true }) }
        if($emach.Count){ [void](Invoke-Step '恢复代理环境变量(系统级)' ((@($emach | ForEach-Object { $_.Name + '=' + $_.Machine })) -join ',') -Admin -Body { foreach($e in $emach){ [Environment]::SetEnvironmentVariable([string]$e.Name,[string]$e.Machine,'Machine') }; return $true }) }
        if(-not $euser.Count -and -not $emach.Count){ Inf '备份中无代理环境变量，跳过' }
    } else { Inf '备份中没有 env-proxy.json，跳过代理环境变量恢复' }

    # 2c) NRPT（Add-DnsClientNrptRule 重建，需要管理员）
    $nrptFile = Join-Path $Dir 'nrpt.json'
    if(Test-Path $nrptFile){
        $nlist = @(); try { $nlist = @(Read-JsonArray $nrptFile) } catch { $nlist = @(); Wr 'nrpt.json 解析失败' }
        $ntargets = @($nlist | Where-Object { $_ -and $_.PSObject.Properties['Namespace'] -and ([string]$_.Namespace) })
        if($ntargets.Count){
            [void](Invoke-Step '恢复 NRPT 策略' ((@($ntargets | ForEach-Object { $_.Namespace })) -join ',') -Admin -Body {
                $n = 0
                foreach($r in $ntargets){
                    $ns = [string]$r.Namespace
                    if(@(Get-DnsClientNrptRule -Namespace $ns -ErrorAction SilentlyContinue).Count){ continue }
                    $servers = @(); if($r.PSObject.Properties['NameServers']){ $servers = @(([string]$r.NameServers) -split ',' | Where-Object { $_ }) }
                    if($servers.Count){ Add-DnsClientNrptRule -Namespace $ns -NameServers $servers -ErrorAction Stop | Out-Null }
                    else { Add-DnsClientNrptRule -Namespace $ns -ErrorAction Stop | Out-Null }
                    $n++
                }
                $script:StepNote = ($n.ToString() + ' 条')
                return $true
            })
        } else { Inf '备份中无 NRPT 规则，跳过' }
    } else { Inf '备份中没有 nrpt.json，跳过 NRPT 恢复' }

    # 2d) portproxy（netsh exec 备份的 .nsh 脚本，需要管理员；兼容旧版 portproxy.txt）
    $ppn = Join-Path $Dir 'portproxy.nsh'
    if(-not (Test-Path $ppn)){ $ppt = Join-Path $Dir 'portproxy.txt'; if((Test-Path $ppt) -and ((Get-Content $ppt -Raw) -match 'add v[46]tov[46]')){ $ppn = $ppt } }
    if(Test-Path $ppn){
        $hasRule = ((Get-Content $ppn -Raw) -match 'add v[46]tov[46]')
        [void](Invoke-Step '恢复 portproxy 转发' ($ppn + $(if($hasRule){ '' } else { '（无规则，空操作）' })) -Admin -Body { return (Run 'netsh' @('exec',$ppn)) })
    } else { Inf '备份中没有 portproxy.nsh，跳过 portproxy 恢复' }

    # 3) DNS（需要管理员）
    $dnsFile = Join-Path $Dir 'dns.json'
    if(Test-Path $dnsFile){
        $list = @()
        try { $list = @(Read-JsonArray $dnsFile); if($list.Count -eq 0){ Wr 'dns.json 为空或不可解析' } } catch { $list = @(); Wr 'dns.json 解析失败' }
        $targets = @()
        foreach($e in $list){ if($e -and $e.PSObject.Properties['InterfaceIndex']){ $targets += $e } }
        $dnsDesc = @($targets | ForEach-Object { $s = ''; if($_.PSObject.Properties['Servers']){ $s = [string]$_.Servers }; $_.InterfaceAlias + ' -> ' + $(if($s){ $s } else { '自动获取' }) }) -join '; '
        [void](Invoke-Step '恢复 DNS 服务器' $dnsDesc -Admin -Body {
            $n = 0
            foreach($e in $targets){
                $ad = Get-NetAdapter -InterfaceIndex ([int]$e.InterfaceIndex) -ErrorAction SilentlyContinue
                if(-not $ad){ Wr ("  网卡索引 " + $e.InterfaceIndex + " 已不存在，跳过其 DNS 恢复"); continue }
                $s = ''; if($e.PSObject.Properties['Servers']){ $s = [string]$_.Servers }
                if($s){ Set-DnsClientServerAddress -InterfaceIndex ([int]$e.InterfaceIndex) -ServerAddresses @($s -split ',') -ErrorAction Stop }
                else { Set-DnsClientServerAddress -InterfaceIndex ([int]$e.InterfaceIndex) -ResetServerAddresses -ErrorAction Stop }
                $n++
            }
            $script:StepNote = ($n.ToString() + ' 块网卡')
            return $true
        })
    } else { Inf '备份中没有 dns.json，跳过 DNS 恢复' }

    # 4) hosts（需要管理员）
    $hostsBak = Join-Path $Dir 'hosts.bak'
    if(Test-Path $hostsBak){
        $hostsDst = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
        [void](Invoke-Step '恢复 hosts' ($hostsBak + ' -> ' + $hostsDst) -Admin -Body { Copy-Item $hostsBak $hostsDst -Force -ErrorAction Stop; return $true })
    } else { Inf '备份中没有 hosts.bak，跳过 hosts 恢复' }

    # 5) 刷新
    [void](Invoke-Step '刷新 DNS 缓存与 WinINET' 'ipconfig /flushdns + InternetSetOption' -Body { [void](Run 'ipconfig' @('/flushdns')); Invoke-WinInetRefresh; return $true })
    Ok '回滚完成'
}

function Show-Summary {
    Step '结果汇总'
    if($script:Actions.Count){
        $script:Actions | Format-Table -AutoSize | Out-String -Width 200 | ForEach-Object { Write-Host $_ }
    }
    if($script:Findings.Count -and -not $Diag){
        Write-Host ''
        Write-Host '诊断明细：' -ForegroundColor Cyan
        $script:Findings | Format-Table -AutoSize | Out-String -Width 200 | ForEach-Object { Write-Host $_ }
    }
    if($script:AdminSkipped.Count){
        Wr ('以下 ' + $script:AdminSkipped.Count + ' 个步骤需要管理员权限，本次已跳过：' + ($script:AdminSkipped -join '、'))
        Wr '请右键“以管理员身份运行”NetFix.bat / NetFix.exe 后重跑，这些步骤才会生效'
    } elseif($script:DryRun -and -not $Diag){ Inf '演练模式：以上步骤均未真正执行' }
    elseif(-not $script:IsAdmin -and -not $Diag -and $script:Actions.Count){ Inf '非管理员运行：只执行了无需提权的步骤' }
    if(-not $Diag -and -not $BackupOnly){ Wr '如果仍不通：先确认所有梯子已退出，再运行  NetFix.bat -Deep -DisableTun' }
}

# ---------------- main ----------------
Show-Banner
$log = $null
if($script:DryRun){
    Inf '演练模式：不写日志文件'
} else {
    try {
        $logDir = Join-Path $BackupRoot 'logs'
        New-Item -ItemType Directory -Path $logDir -Force -ErrorAction Stop | Out-Null
        $log = Join-Path $logDir ("netfix-" + $script:Ts + ".log")
        Start-Transcript -Path $log -Append -ErrorAction Stop | Out-Null
    } catch { $log = $null }
}

$bak = $null
if($Restore){
    Restore-Backup $Restore
} elseif($BackupOnly){
    $bak = New-Backup
    if($bak){ Ok ("备份完成: " + $bak) } else { Bad '备份未完成（已跳过或目录不可写）' }
    Show-Summary
} else {
    if($Diag){ Inf '仅诊断：不创建备份（备份只在修复 / -BackupOnly 时写入）' }
    else { $bak = New-Backup }
    Invoke-Diagnose
    if($Diag){
        Show-Summary
    } else {
        Invoke-Repair
        # 修复后复检（静默）：结果写入 FindingsAfter；-DryRun 下同样执行，结果应与修复前一致
        $script:Ladder = $null
        $script:FindingTarget = $script:FindingsAfter
        $script:Quiet = $true
        try { Invoke-Diagnose -Quiet } catch { $script:Quiet = $false; Wr ("复检失败: " + $_.Exception.Message) }
        finally { $script:Quiet = $false; $script:FindingTarget = $script:Findings }
        $afFail = @($script:FindingsAfter | Where-Object { $_.状态 -eq 'FAIL' }).Count
        $afWarn = @($script:FindingsAfter | Where-Object { $_.状态 -eq 'WARN' }).Count
        $beFail = @($script:Findings | Where-Object { $_.状态 -eq 'FAIL' }).Count
        $beWarn = @($script:Findings | Where-Object { $_.状态 -eq 'WARN' }).Count
        Inf ("修复后复检: FAIL " + $afFail + " / WARN " + $afWarn + "（修复前 FAIL " + $beFail + " / WARN " + $beWarn + "）")
        Invoke-Verify
        Show-Summary
    }
}

if($log){ try { Stop-Transcript | Out-Null } catch {} }
Inf ("日志: " + $(if($log){ $log } else { '（无）' }))

if($JsonOut){
    try {
        $res = [ordered]@{
            EngineVersion = $script:EngineVersion; Ts = $script:Ts; IsAdmin = [bool]$script:IsAdmin
            DryRun = [bool]$script:DryRun; Diag = [bool]$Diag; Deep = [bool]$script:Deep; BackupDir = [string]$bak
            Findings = @($script:Findings.ToArray()); FindingsAfter = @($script:FindingsAfter.ToArray()); Actions = @($script:Actions.ToArray())
        }
        [IO.File]::WriteAllText($JsonOut, ($res | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $false))
    } catch { Wr ("写 JSON 失败: " + $_.Exception.Message) }
}
