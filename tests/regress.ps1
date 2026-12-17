#Requires -Version 5.1
<#
.SYNOPSIS
    NetFix 引擎回归测试（在 Windows PowerShell 5.1 下运行）
.DESCRIPTION
    用例（均为只读或演练，不改系统状态）：
      1. -Diag -SkipBackup -JsonOut              退出码 0；无异常行；JSON 字段齐全；Findings/Actions 为数组；Diag=true
      2. -DryRun -SkipBackup -JsonOut            DryRun=true；Actions 全为“演练”；不创建备份目录；注册表/WinHTTP 前后一致（零写操作）
      3. -Restore <不存在目录>                    退出码 0；提示“备份不存在”；无异常行
      4. -Diag -SkipBackup -JsonOut -Deep         Deep=true；Diag=true；JSON 合法
      5. Set-StrictMode -Version Latest 下跑 -Diag  无 StrictMode 报错（未定义变量/属性）
      6. -Restore <仅含当前注册表导出的临时备份>    回滚路径走通：注册表导入 OK，WinHTTP/portproxy 标注跳过(需管理员)，代理环境变量按备份恢复，空 NRPT 不产生步骤，系统状态前后一致
      7. -DryRun -SkipBackup -Deep -ResetIpv6    深度/IPv6 步骤仅“演练”，无异常
      8. 结构化单测（从引擎 AST 提取纯函数）      梯子判定排除 Session 0 / service 进程；Running 只看 存活代理/监听端口/非服务进程；
                                                  回环与非回环代理的 TCP 存活测试 ≤300ms；RDP 会话判定；本机 Diag 不因后台服务记 WARN
      9. -Diag（不带 -SkipBackup）                不创建 backup-* 目录，BackupDir 为空
      10. -BackupOnly                             10 个备份文件齐全（含 env-proxy.json / nrpt.json / portproxy.nsh）
      11. netsh 重置输出判定样本（S1）             12 个样本（含 netsh 真实拼写 Sucessfully、中英文成功/失败样本）全部符合预期
      12. 网络恢复中 FAIL 降级（G1）               ConvertTo-RecoveringFinding：恢复中 FAIL→WARN+后缀+建议；非恢复中原口径；OK/WARN 不动
      13. 服务重启带超时（B1）                     Restart-ServiceWithTimeout：不存在的服务快速失败、≤15s、无残留作业
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\regress.ps1
    pwsh -File tests\regress.ps1   # 非 5.1 时会自动用 powershell.exe 重新启动自身
#>
[CmdletBinding()]
param(
    [string]$Engine = ''
)

if(-not $Engine){ $Engine = Join-Path (Split-Path -Parent $PSScriptRoot) 'NetFix.ps1' }
if($PSVersionTable.PSEdition -ne 'Desktop'){
    Write-Host ('当前为 PowerShell ' + $PSVersionTable.PSVersion + '，自动切换到 powershell.exe 5.1 执行...')
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath -Engine $Engine
    exit $LASTEXITCODE
}

$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
if(-not (Test-Path $Engine)){ Write-Host ("找不到引擎: " + $Engine); exit 2 }

$script:Results = New-Object System.Collections.ArrayList
$script:Failures = 0
function Read-Json {
    param([string]$Path)
    try { return (Get-Content $Path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop) } catch { return $null }
}
# 从引擎脚本 AST 中提取指定函数的完整定义文本（调用方须在脚本顶层 Invoke-Expression，使函数定义在脚本作用域）
$script:EngineAst = $null
function Get-EngineFunctionText {
    param([string]$Name)
    if(-not $script:EngineAst){
        $tokens = $null; $errors = $null
        $script:EngineAst = [Management.Automation.Language.Parser]::ParseFile($Engine, [ref]$tokens, [ref]$errors)
    }
    $f = @($script:EngineAst.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)) | Select-Object -First 1
    if(-not $f){ return $null }
    return $f.Extent.Text
}
function Assert {
    param([string]$Name,[bool]$Cond,[string]$Detail = '')
    $r = 'PASS'; $color = 'Green'
    if(-not $Cond){ $r = 'FAIL'; $color = 'Red'; $script:Failures++ }
    [void]$script:Results.Add([pscustomobject]@{ 用例 = $Name; 结果 = $r; 说明 = $Detail })
    $line = ("  [" + $r + "] " + $Name); if($Detail){ $line += ("  -- " + $Detail) }
    Write-Host $line -ForegroundColor $color
}
# 在独立 powershell.exe 5.1 进程中运行引擎，返回 @{Exit;Text;Ms}
function Invoke-Engine {
    param([string[]]$EngineArgs,[switch]$Strict)
    $argText = (($EngineArgs | ForEach-Object { if(([string]$_) -match '^-[A-Za-z][A-Za-z0-9]*$'){ [string]$_ } else { "'" + ([string]$_ -replace "'","''") + "'" } }) -join ' ')
    $pre = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
    if($Strict){ $pre = "Set-StrictMode -Version Latest; " + $pre }
    $cmd = $pre + "& '" + ($Engine -replace "'","''") + "' " + $argText
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $out = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $cmd 2>&1 | ForEach-Object { [string]$_ })
    $code = $LASTEXITCODE
    return @{ Exit = $code; Text = ($out -join "`n"); Ms = $sw.ElapsedMilliseconds }
}
function Test-JsonShape {
    param($Json,[string]$Label)
    if(-not $Json){ Assert ($Label + ': JSON 可解析') $false '解析失败或文件不存在'; return $false }
    $ok = $true; $missing = @()
    foreach($f in 'Ts','IsAdmin','DryRun','Diag','Deep','BackupDir','Findings','FindingsAfter','Actions'){
        if(-not $Json.PSObject.Properties[$f]){ $missing += $f }
    }
    Assert ($Label + ': 顶层字段齐全') ($missing.Count -eq 0) $(if($missing.Count){ '缺 ' + ($missing -join ',') } else { 'Ts/IsAdmin/DryRun/Diag/Deep/BackupDir/Findings/FindingsAfter/Actions' })
    if($missing.Count){ return $false }
    Assert ($Label + ': Findings 为数组') (($Json.Findings -is [System.Array])) ('Count=' + @($Json.Findings).Count)
    Assert ($Label + ': FindingsAfter 为数组') (($Json.FindingsAfter -is [System.Array])) ('Count=' + @($Json.FindingsAfter).Count)
    Assert ($Label + ': Actions 为数组') (($Json.Actions -is [System.Array])) ('Count=' + @($Json.Actions).Count)
    $badF = @($Json.Findings | Where-Object { -not ($_.PSObject.Properties['项目'] -and $_.PSObject.Properties['状态'] -and $_.PSObject.Properties['详情'] -and $_.PSObject.Properties['建议']) })
    Assert ($Label + ': Findings 每项含 项目/状态/详情/建议') ($badF.Count -eq 0) $(if($badF.Count){ '异常 ' + $badF.Count + ' 项' } else { '' })
    $badFA = @($Json.FindingsAfter | Where-Object { -not ($_.PSObject.Properties['项目'] -and $_.PSObject.Properties['状态'] -and $_.PSObject.Properties['详情'] -and $_.PSObject.Properties['建议']) })
    Assert ($Label + ': FindingsAfter 每项含 项目/状态/详情/建议') ($badFA.Count -eq 0) $(if($badFA.Count){ '异常 ' + $badFA.Count + ' 项' } else { '' })
    $badS = @($Json.Findings | Where-Object { @('OK','WARN','FAIL','INFO') -notcontains $_.状态 })
    Assert ($Label + ': Findings 状态取值 OK/WARN/FAIL/INFO') ($badS.Count -eq 0) $(if($badS.Count){ ($badS | ForEach-Object { $_.状态 }) -join ',' } else { '' })
    $badA = @($Json.Actions | Where-Object { -not ($_.PSObject.Properties['步骤'] -and $_.PSObject.Properties['详情'] -and $_.PSObject.Properties['结果']) })
    Assert ($Label + ': Actions 每项含 步骤/详情/结果') ($badA.Count -eq 0) $(if($badA.Count){ '异常 ' + $badA.Count + ' 项' } else { '' })
    return ($badF.Count -eq 0 -and $badA.Count -eq 0)
}
function Test-NoException {
    param($Run,[string]$Label)
    $m = [regex]::Matches($Run.Text, 'FullyQualifiedErrorId|所在位置 行|At line:\d+|ParserError|未经设置|cannot be retrieved')
    Assert ($Label + ': 无异常/StrictMode 报错行') ($m.Count -eq 0 -and $Run.Exit -eq 0) ('exit=' + $Run.Exit + ', ' + $Run.Ms + 'ms' + $(if($m.Count){ '; ' + ($Run.Text -split "`n" | Where-Object { $_ -match 'FullyQualifiedErrorId|cannot be retrieved|未经设置' } | Select-Object -First 1) } else { '' }))
}
function Get-SystemState {
    $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $p = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
    $pe = ''; $ps = ''; $pac = ''
    if($p){ if($p.PSObject.Properties['ProxyEnable']){ $pe = [string]$p.ProxyEnable }; if($p.PSObject.Properties['ProxyServer']){ $ps = [string]$p.ProxyServer }; if($p.PSObject.Properties['AutoConfigURL']){ $pac = [string]$p.AutoConfigURL } }
    $wh = ((& netsh.exe winhttp show proxy 2>&1) -join ' ') -replace '\s+',' '
    return ('ProxyEnable=' + $pe + '|ProxyServer=' + $ps + '|AutoConfigURL=' + $pac + '|WinHTTP=' + $wh.Trim())
}

Write-Host ''
Write-Host '==== NetFix 引擎回归（Windows PowerShell 5.1）====' -ForegroundColor Cyan
Write-Host ("引擎: " + $Engine + "   管理员: " + ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))

$tmpRoot = Join-Path ([IO.Path]::GetTempPath()) ('netfix-regress-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $tmpRoot -Force | Out-Null
Write-Host ("临时目录: " + $tmpRoot)

# ---------- 1. -Diag ----------
Write-Host ''
Write-Host '-- 1. -Diag -SkipBackup -JsonOut' -ForegroundColor Yellow
$j1 = Join-Path $tmpRoot 'diag.json'
$r = Invoke-Engine @('-Diag','-SkipBackup','-BackupRoot',(Join-Path $tmpRoot 'root1'),'-JsonOut',$j1)
Test-NoException $r 'Diag'
$j = Read-Json $j1
if(Test-JsonShape $j 'Diag'){
    Assert 'Diag: Diag=true / DryRun=false' ($j.Diag -eq $true -and $j.DryRun -eq $false) ('Diag=' + $j.Diag + ', DryRun=' + $j.DryRun)
    Assert 'Diag: 有 Findings' (@($j.Findings).Count -gt 0) ((@($j.Findings | ForEach-Object { $_.项目 })) -join ', ')
    Assert 'Diag: Actions 为空数组' (@($j.Actions).Count -eq 0 -and ($j.Actions -is [System.Array])) ''
    Assert 'Diag: FindingsAfter 为空数组' ((@($j.FindingsAfter).Count -eq 0) -and ($j.FindingsAfter -is [System.Array])) ('Count=' + @($j.FindingsAfter).Count)
}

# ---------- 2. -DryRun（零写操作）----------
Write-Host ''
Write-Host '-- 2. -DryRun -SkipBackup -JsonOut' -ForegroundColor Yellow
$before = Get-SystemState
$j2 = Join-Path $tmpRoot 'dry.json'
$root2 = Join-Path $tmpRoot 'root2-dry'
$r = Invoke-Engine @('-DryRun','-SkipBackup','-BackupRoot',$root2,'-JsonOut',$j2)
Test-NoException $r 'DryRun'
$after = Get-SystemState
Assert 'DryRun: 注册表代理/WinHTTP 前后一致' ($before -eq $after) $(if($before -eq $after){ '零写操作' } else { '前=' + $before + ' 后=' + $after })
Assert 'DryRun: 未创建备份/日志目录' (-not (Test-Path $root2)) $root2
$j = Read-Json $j2
if(Test-JsonShape $j 'DryRun'){
    Assert 'DryRun: DryRun=true / Diag=false' ($j.DryRun -eq $true -and $j.Diag -eq $false) ('DryRun=' + $j.DryRun + ', Diag=' + $j.Diag)
    $notDry = @($j.Actions | Where-Object { $_.结果 -ne '演练' })
    Assert 'DryRun: Actions 全为“演练”' ($notDry.Count -eq 0 -and @($j.Actions).Count -gt 0) ((@($j.Actions | ForEach-Object { $_.步骤 + '=' + $_.结果 })) -join '; ')
    Assert 'DryRun: BackupDir 为空' ([string]::IsNullOrEmpty([string]$j.BackupDir)) ('BackupDir=' + $j.BackupDir)
    # FindingsAfter：DryRun 下复检应与修复前一致（项目集合相同），且静默复检不重复打印诊断标题
    $namesBefore = @($j.Findings | ForEach-Object { $_.项目 } | Sort-Object) -join '|'
    $namesAfter  = @($j.FindingsAfter | ForEach-Object { $_.项目 } | Sort-Object) -join '|'
    Assert 'DryRun: FindingsAfter 数量 >0 且项目集合与修复前一致' (@($j.FindingsAfter).Count -gt 0 -and ($namesBefore -eq $namesAfter)) ('前=' + @($j.Findings).Count + ' 后=' + @($j.FindingsAfter).Count)
    $hdrCount = [regex]::Matches($r.Text, [regex]::Escape('=== 1/3  诊断（只读） ===')).Count
    Assert 'DryRun: 复检静默，诊断标题只打印一次' ($hdrCount -le 1) ('出现 ' + $hdrCount + ' 次')
    Assert 'DryRun: 打印一行复检汇总' ($r.Text -match '修复后复检: FAIL \d+ / WARN \d+') ''
}

# ---------- 3. -Restore 不存在目录 ----------
Write-Host ''
Write-Host '-- 3. -Restore <不存在目录>' -ForegroundColor Yellow
$j3 = Join-Path $tmpRoot 'restore-missing.json'
$noDir = Join-Path $tmpRoot 'no-such-backup-dir'
$r = Invoke-Engine @('-Restore',$noDir,'-BackupRoot',(Join-Path $tmpRoot 'root3'),'-JsonOut',$j3)
Test-NoException $r 'Restore(不存在)'
Assert 'Restore(不存在): 提示“备份不存在”' ($r.Text -match '备份不存在') ''
$j = Read-Json $j3
if(Test-JsonShape $j 'Restore(不存在)'){
    $act = @($j.Actions | Where-Object { $_.步骤 -eq '回滚备份' })
    Assert 'Restore(不存在): 记录一条失败 Action' ($act.Count -eq 1 -and $act[0].结果 -eq '失败') $(if($act.Count){ $act[0].结果 } else { '无' })
    Assert 'Restore(不存在): FindingsAfter 为空数组' ((@($j.FindingsAfter).Count -eq 0) -and ($j.FindingsAfter -is [System.Array])) ''
}

# ---------- 4. -Diag -Deep ----------
Write-Host ''
Write-Host '-- 4. -Diag -SkipBackup -JsonOut -Deep' -ForegroundColor Yellow
$j4 = Join-Path $tmpRoot 'diag-deep.json'
$r = Invoke-Engine @('-Diag','-SkipBackup','-Deep','-BackupRoot',(Join-Path $tmpRoot 'root4'),'-JsonOut',$j4)
Test-NoException $r 'Diag+Deep'
$j = Read-Json $j4
if(Test-JsonShape $j 'Diag+Deep'){
    Assert 'Diag+Deep: Deep=true / Diag=true' ($j.Deep -eq $true -and $j.Diag -eq $true) ('Deep=' + $j.Deep + ', Diag=' + $j.Diag)
    Assert 'Diag+Deep: 诊断不做修复动作' (@($j.Actions).Count -eq 0) ''
}

# ---------- 5. StrictMode Latest ----------
Write-Host ''
Write-Host '-- 5. Set-StrictMode -Version Latest + -Diag' -ForegroundColor Yellow
$j5 = Join-Path $tmpRoot 'diag-strict.json'
$r = Invoke-Engine @('-Diag','-SkipBackup','-BackupRoot',(Join-Path $tmpRoot 'root5'),'-JsonOut',$j5) -Strict
Test-NoException $r 'StrictMode Diag'
Assert 'StrictMode Diag: JSON 生成' (Test-Path $j5) ''

# ---------- 6. -Restore 同值备份（无副作用回滚）----------
Write-Host ''
Write-Host '-- 6. -Restore <临时备份(仅注册表导出)>' -ForegroundColor Yellow
$bk = Join-Path $tmpRoot 'backup-probe'
New-Item -ItemType Directory -Path $bk -Force | Out-Null
& reg.exe export 'HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings' (Join-Path $bk 'Internet-Settings.reg') /y 2>&1 | Out-Null
'{"Mode":"direct","Proxy":"","Bypass":""}' | Set-Content (Join-Path $bk 'winhttp.json') -Encoding UTF8
'[{"Name":"NETFIX_PROBE_VAR","User":"http://127.0.0.1:9","Machine":""}]' | Set-Content (Join-Path $bk 'env-proxy.json') -Encoding UTF8
'[]' | Set-Content (Join-Path $bk 'nrpt.json') -Encoding UTF8
'# netfix regress: no portproxy rule' | Set-Content (Join-Path $bk 'portproxy.nsh') -Encoding ASCII
$before = Get-SystemState
$j6 = Join-Path $tmpRoot 'restore-same.json'
$r = Invoke-Engine @('-Restore',$bk,'-BackupRoot',(Join-Path $tmpRoot 'root6'),'-JsonOut',$j6)
Test-NoException $r 'Restore(同值)'
$after = Get-SystemState
Assert 'Restore(同值): 系统状态前后一致' ($before -eq $after) ''
try {
    $probeVal = [Environment]::GetEnvironmentVariable('NETFIX_PROBE_VAR','User')
    Assert 'Restore(同值): 代理环境变量按备份恢复(用户级)' ($probeVal -eq 'http://127.0.0.1:9') ('NETFIX_PROBE_VAR=' + $probeVal)
} finally { [Environment]::SetEnvironmentVariable('NETFIX_PROBE_VAR',$null,'User') }
$j = Read-Json $j6
if(Test-JsonShape $j 'Restore(同值)'){
    $regStep = @($j.Actions | Where-Object { ([string]$_.步骤).StartsWith('恢复 Internet Settings') })
    Assert 'Restore(同值): 注册表导入步骤 OK' ($regStep.Count -eq 1 -and $regStep[0].结果 -eq 'OK') $(if($regStep.Count){ $regStep[0].结果 } else { '无此步骤' })
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $whStep = @($j.Actions | Where-Object { ([string]$_.步骤).StartsWith('恢复 WinHTTP') })
    if($isAdmin){ Assert 'Restore(同值): WinHTTP 步骤执行' ($whStep.Count -eq 1 -and $whStep[0].结果 -eq 'OK') '' }
    else { Assert 'Restore(同值): WinHTTP 步骤标注 跳过(需管理员)' ($whStep.Count -eq 1 -and $whStep[0].结果 -eq '跳过(需管理员)') $(if($whStep.Count){ $whStep[0].结果 } else { '无此步骤' }) }
    Assert 'Restore(同值): 提示汇总需提权步骤' ($isAdmin -or ($r.Text -match '需要管理员权限')) ''
    $ppStep = @($j.Actions | Where-Object { $_.步骤 -eq '恢复 portproxy 转发' })
    Assert 'Restore(同值): portproxy 恢复步骤存在（非管理员标注跳过）' ($ppStep.Count -eq 1 -and ($isAdmin -or $ppStep[0].结果 -eq '跳过(需管理员)')) $(if($ppStep.Count){ $ppStep[0].结果 } else { '无此步骤' })
    $nrStep = @($j.Actions | Where-Object { $_.步骤 -eq '恢复 NRPT 策略' })
    Assert 'Restore(同值): 空 NRPT 备份不产生恢复步骤' ($nrStep.Count -eq 0) ''
    $envStep = @($j.Actions | Where-Object { $_.步骤 -eq '恢复代理环境变量(用户级)' })
    Assert 'Restore(同值): 用户级环境变量恢复步骤 OK' ($envStep.Count -eq 1 -and $envStep[0].结果 -eq 'OK') $(if($envStep.Count){ $envStep[0].结果 } else { '无此步骤' })
}

# ---------- 7. -DryRun -Deep -ResetIpv6 ----------
Write-Host ''
Write-Host '-- 7. -DryRun -SkipBackup -Deep -ResetIpv6 -DisableTun' -ForegroundColor Yellow
$before = Get-SystemState
$j7 = Join-Path $tmpRoot 'dry-deep.json'
$root7 = Join-Path $tmpRoot 'root7-dry'
$r = Invoke-Engine @('-DryRun','-SkipBackup','-Deep','-ResetIpv6','-DisableTun','-BackupRoot',$root7,'-JsonOut',$j7)
Test-NoException $r 'DryRun+Deep'
Assert 'DryRun+Deep: 注册表代理/WinHTTP 前后一致' ($before -eq (Get-SystemState)) ''
Assert 'DryRun+Deep: 未创建备份/日志目录' (-not (Test-Path $root7)) ''
$j = Read-Json $j7
if(Test-JsonShape $j 'DryRun+Deep'){
    $names = @($j.Actions | ForEach-Object { $_.步骤 })
    Assert 'DryRun+Deep: Deep=true' ($j.Deep -eq $true) ''
    Assert 'DryRun+Deep: 含“重置 Winsock/TCP 栈”与“网卡重载”且为演练' (($names -contains '重置 Winsock/TCP 栈') -and ($names -contains '网卡重载（免重启）') -and (@($j.Actions | Where-Object { $_.结果 -ne '演练' }).Count -eq 0)) ($names -join ', ')
    Assert 'DryRun+Deep: 不出现「跳过(梯子运行中)」' (@($j.Actions | Where-Object { $_.结果 -eq '跳过(梯子运行中)' }).Count -eq 0) ''
    Assert 'DryRun+Deep: FindingsAfter 数量 >0' (@($j.FindingsAfter).Count -gt 0) ('Count=' + @($j.FindingsAfter).Count)
}

# ---------- 8. 结构化单测：梯子判定(S1) / 代理存活(G6) / 远程会话(G3) ----------
Write-Host ''
Write-Host '-- 8. 结构化单测：Get-LadderProcessHits / Test-LadderRunning / Test-ProxyAlive / Test-RemoteSession' -ForegroundColor Yellow
foreach($fn in 'Test-TcpConnect','Test-ProxyAlive','Get-LadderProcessHits','Test-LadderRunning','Test-RemoteSession'){
    $fnText = Get-EngineFunctionText $fn
    if(-not $fnText){ Assert ('单测: 可从引擎提取函数 ' + $fn) $false '未找到函数定义' } else { Invoke-Expression $fnText }
}
$fake = @(
    [pscustomobject]@{ ProcessName = 'clash'; SessionId = 1 },
    [pscustomobject]@{ ProcessName = 'clash-verge-service'; SessionId = 0 },
    [pscustomobject]@{ ProcessName = 'v2ray'; SessionId = 0 },
    [pscustomobject]@{ ProcessName = 'warp-svc'; SessionId = 1 },
    [pscustomobject]@{ ProcessName = 'notepad'; SessionId = 1 }
)
$hits = Get-LadderProcessHits -Processes $fake -Pattern 'clash|v2ray|warp'
Assert '单测: 当前会话伪进程 clash 被判为梯子进程' ($hits.Names.Count -eq 1 -and $hits.Names[0] -eq 'clash') ('Names=' + ($hits.Names -join ','))
Assert '单测: Session 0 的 clash-verge-service 不计入梯子进程' (($hits.Services -contains 'clash-verge-service') -and -not ($hits.Names -contains 'clash-verge-service')) ('Services=' + ($hits.Services -join ','))
Assert '单测: Session 0 的 v2ray 不计入梯子进程' (-not ($hits.Names -contains 'v2ray')) ''
Assert '单测: 名称以 svc 结尾的 warp-svc 不计入梯子进程' ((-not ($hits.Names -contains 'warp-svc')) -and ($hits.Services -contains 'warp-svc')) ''
$st = Test-LadderRunning -ProxyAlive $false -Processes @() -Listeners @()
Assert '单测: 仅后台服务时 Running=false' ($st.Running -eq $false) ''
$st = Test-LadderRunning -ProxyAlive $false -Processes @($hits.Names) -Listeners @()
Assert '单测: 有非服务梯子进程时 Running=true' ($st.Running -eq $true -and $st.Reason -match 'clash') $st.Reason
$st = Test-LadderRunning -ProxyAlive $false -Processes @() -Listeners @('clash:7890')
Assert '单测: 梯子端口监听时 Running=true' ($st.Running -eq $true -and $st.Reason -match '7890') $st.Reason
$st = Test-LadderRunning -ProxyAlive $true -Processes @() -Listeners @() -ProxyString '127.0.0.1:7890'
Assert '单测: 系统代理存活时 Running=true' ($st.Running -eq $true -and $st.Reason -match '7890') $st.Reason
$listener = $null
try {
    $listener = New-Object System.Net.Sockets.TcpListener ([Net.IPAddress]::Loopback), 0
    $listener.Start()
    $lport = ([Net.IPEndPoint]$listener.LocalEndpoint).Port
    Assert '单测: 回环代理端口在监听 → 存活' ((Test-ProxyAlive ('127.0.0.1:' + $lport)) -eq $true) ('port=' + $lport)
} catch { Assert '单测: 回环监听器启动' $false $_.Exception.Message }
finally { if($listener){ try { $listener.Stop() } catch {} } }
Assert '单测: 回环代理端口无监听 → 不存活' ((Test-ProxyAlive '127.0.0.1:1') -eq $false) ''
$sw = [Diagnostics.Stopwatch]::StartNew(); $aliveCorp = Test-ProxyAlive 'corp-proxy.invalid:8080'; $msCorp = $sw.ElapsedMilliseconds
Assert '单测: 非回环代理无法解析 → 不存活且 ≤2s' (($aliveCorp -eq $false) -and ($msCorp -lt 2000)) ($msCorp.ToString() + 'ms')
$sw = [Diagnostics.Stopwatch]::StartNew(); $aliveRfc = Test-ProxyAlive '10.255.255.1:81'; $msRfc = $sw.ElapsedMilliseconds
Assert '单测: 不可路由的非回环代理 → 不存活且 ≤1s（300ms 超时）' (($aliveRfc -eq $false) -and ($msRfc -lt 1000)) ($msRfc.ToString() + 'ms')
Assert '单测: SESSIONNAME=rdp-tcp#5 判为远程会话' ((Test-RemoteSession -SessionName 'rdp-tcp#5') -eq $true) ''
$rdp3389 = (@(Get-NetTCPConnection -LocalPort 3389 -State Established -ErrorAction SilentlyContinue).Count -gt 0)
Assert '单测: SESSIONNAME=Console 且无 3389 连接 → 非远程会话' ((Test-RemoteSession -SessionName 'Console') -eq $rdp3389) $(if($rdp3389){ '本机 3389 有已建立连接，按远程会话处理' } else { 'Console' })
$j = Read-Json $j1
$lf = @(); if($j){ $lf = @($j.Findings | Where-Object { $_.项目 -eq '梯子进程/端口' }) }
Assert '集成: Diag 的梯子进程/端口 不因后台服务记 WARN' ($lf.Count -eq 1 -and ($lf[0].状态 -ne 'WARN' -or ($lf[0].详情 -notmatch '梯子进程\s+[^；,]*(service|svc)'))) $(if($lf.Count){ $lf[0].状态 + ' / ' + $lf[0].详情 } else { '无此项' })

# ---------- 9. -Diag 默认不备份（G7）----------
Write-Host ''
Write-Host '-- 9. -Diag（不带 -SkipBackup）不创建备份目录' -ForegroundColor Yellow
$root9 = Join-Path $tmpRoot 'root9-diag'
$j9 = Join-Path $tmpRoot 'diag-nobackup.json'
$r = Invoke-Engine @('-Diag','-BackupRoot',$root9,'-JsonOut',$j9)
Test-NoException $r 'Diag(默认)'
$bkDirs = @(); if(Test-Path $root9){ $bkDirs = @(Get-ChildItem $root9 -Directory -Filter 'backup-*' -ErrorAction SilentlyContinue) }
Assert 'Diag(默认): 未创建 backup-* 目录' ($bkDirs.Count -eq 0) $(if($bkDirs.Count){ ($bkDirs | ForEach-Object { $_.Name }) -join ',' } else { '0 个' })
$j = Read-Json $j9
Assert 'Diag(默认): BackupDir 为空' ($j -and [string]::IsNullOrEmpty([string]$j.BackupDir)) ('BackupDir=' + $j.BackupDir)

# ---------- 10. -BackupOnly 备份文件齐全（G4）----------
Write-Host ''
Write-Host '-- 10. -BackupOnly 备份文件齐全' -ForegroundColor Yellow
$root10 = Join-Path $tmpRoot 'root10-backup'
$j10 = Join-Path $tmpRoot 'backuponly.json'
$r = Invoke-Engine @('-BackupOnly','-BackupRoot',$root10,'-JsonOut',$j10)
Test-NoException $r 'BackupOnly'
$j = Read-Json $j10
$want = 'Internet-Settings.reg','winhttp.json','winhttp-proxy.txt','dns.json','hosts.bak','route-print.txt','portproxy.nsh','winsock-catalog.txt','env-proxy.json','nrpt.json'
$bkDir = [string]$j.BackupDir
$missing = @(); if($bkDir -and (Test-Path $bkDir)){ foreach($f in $want){ if(-not (Test-Path (Join-Path $bkDir $f))){ $missing += $f } } } else { $missing = $want }
Assert 'BackupOnly: JSON BackupDir 指向备份目录' ($bkDir -and (Test-Path $bkDir)) $bkDir
Assert 'BackupOnly: 10 个备份文件齐全' ($missing.Count -eq 0) $(if($missing.Count){ '缺 ' + ($missing -join ',') } else { '全部存在' })
Assert 'BackupOnly: Findings/Actions 为空数组' ($j -and @($j.Findings).Count -eq 0 -and @($j.Actions).Count -eq 0) ''
Assert 'BackupOnly: FindingsAfter 为空数组' ($j -and (@($j.FindingsAfter).Count -eq 0) -and ($j.FindingsAfter -is [System.Array])) ''

# ---------- 11. netsh 重置输出判定样本（S1）----------
Write-Host ''
Write-Host '-- 11. netsh 重置输出判定样本（Test-NetshOutput，12 个）' -ForegroundColor Yellow
$fnText = Get-EngineFunctionText 'Test-NetshOutput'
if(-not $fnText){ Assert 'netsh 判定: 可提取 Test-NetshOutput' $false '未找到函数定义' } else { Invoke-Expression $fnText }
$samples = @(
    @{ Name = 'netsh 真实拼写 Sucessfully（用户 18:10 日志原文）'; Text = "Sucessfully reset the Winsock Catalog.`nYou must restart the computer in order to complete the reset."; Expect = $true },
    @{ Name = 'Successfully 正确拼写'; Text = 'Successfully reset the Winsock Catalog.'; Expect = $true },
    @{ Name = 'Resetting Compartment, OK!'; Text = "Resetting Compartment Forwarding, OK!`nResetting Compartment, OK!`nResetting Control Protocol, OK!"; Expect = $true },
    @{ Name = 'Reset of all TCP parameters OK! / Ok.'; Text = "Reset of all TCP parameters OK!`nOk."; Expect = $true },
    @{ Name = '中文 成功地重置了 Winsock 目录'; Text = "成功地重置了 Winsock 目录。`n你必须重新启动计算机才能完成重置。"; Expect = $true },
    @{ Name = '中文 重置操作已成功完成'; Text = '重置操作已成功完成。'; Expect = $true },
    @{ Name = '命令不存在'; Text = 'The following command was not found: winsock resetx.'; Expect = $false },
    @{ Name = '中文 重置失败'; Text = '重置失败。'; Expect = $false },
    @{ Name = '需要提权'; Text = 'The requested operation requires elevation (Run as administrator).'; Expect = $false },
    @{ Name = '空输出'; Text = ''; Expect = $false },
    @{ Name = 'OK 但含 failed'; Text = "Resetting Compartment, OK!`nOperation failed."; Expect = $false },
    @{ Name = '仅重启提示、无成功标记'; Text = 'You must restart the computer in order to complete the reset.'; Expect = $false }
)
$idx = 0
foreach($s in $samples){
    $idx++
    $got = Test-NetshOutput $s.Text
    Assert ('netsh 判定 ' + $idx + '/12: ' + $s.Name) ([bool]$got -eq [bool]$s.Expect) ('期望 ' + $s.Expect + ' 实际 ' + $got)
}

# ---------- 12. 网络恢复中 FAIL 降级（G1）----------
Write-Host ''
Write-Host '-- 12. 网络恢复中 FAIL 降级（ConvertTo-RecoveringFinding）' -ForegroundColor Yellow
$fnText = Get-EngineFunctionText 'ConvertTo-RecoveringFinding'
if(-not $fnText){ Assert 'G1: 可提取 ConvertTo-RecoveringFinding' $false '未找到函数定义' } else { Invoke-Expression $fnText }
if($fnText){
    $rf = ConvertTo-RecoveringFinding 'FAIL' '223.5.5.5 (不可达)' '重置为自动获取' $true
    Assert 'G1: 恢复中 DNS 不可达 FAIL → WARN + 后缀 + 建议' (($rf.Status -eq 'WARN') -and ($rf.Detail -eq '223.5.5.5 (不可达)（网络恢复中）') -and ($rf.Advice -eq '1–2 分钟后重新诊断')) ($rf.Status + ' / ' + $rf.Detail)
    $rf = ConvertTo-RecoveringFinding 'FAIL' '无' '检查网卡 / DHCP / -Renew' $true
    Assert 'G1: 恢复中 默认路由缺失 FAIL → WARN' (($rf.Status -eq 'WARN') -and ($rf.Detail -eq '无（网络恢复中）')) ($rf.Status + ' / ' + $rf.Detail)
    $rf = ConvertTo-RecoveringFinding 'FAIL' '223.5.5.5 (不可达)' '重置为自动获取' $false
    Assert 'G1: 非恢复中 FAIL 原口径不变' (($rf.Status -eq 'FAIL') -and ($rf.Detail -eq '223.5.5.5 (不可达)') -and ($rf.Advice -eq '重置为自动获取')) ($rf.Status + ' / ' + $rf.Detail)
    $rf = ConvertTo-RecoveringFinding 'OK' '8.8.8.8 (20ms)' '' $true
    Assert 'G1: 恢复中 OK/WARN 不改动' (($rf.Status -eq 'OK') -and ($rf.Detail -eq '8.8.8.8 (20ms)')) ($rf.Status + ' / ' + $rf.Detail)
}

# ---------- 13. 服务重启带超时（B1）----------
Write-Host ''
Write-Host '-- 13. Restart-ServiceWithTimeout（不存在的服务应快速失败、≤15s、无残留作业）' -ForegroundColor Yellow
$fnText = Get-EngineFunctionText 'Restart-ServiceWithTimeout'
if(-not $fnText){ Assert 'B1: 可提取 Restart-ServiceWithTimeout' $false '未找到函数定义' } else { Invoke-Expression $fnText }
if($fnText){
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $rs = Restart-ServiceWithTimeout -Name 'NetFixNoSuchService' -TimeoutSec 8
    $msSvc = $sw.ElapsedMilliseconds
    Assert 'B1: 不存在的服务 → Ok=false 且有原因' (($rs.Ok -eq $false) -and (-not [string]::IsNullOrEmpty([string]$rs.Reason))) ([string]$rs.Reason)
    Assert 'B1: 耗时 ≤ 15 秒（8 秒超时 + 作业开销）' ($msSvc -lt 15000) ($msSvc.ToString() + 'ms')
    $jobLeft = @(Get-Job -ErrorAction SilentlyContinue).Count
    Assert 'B1: 无残留后台作业' ($jobLeft -eq 0) ('残留 ' + $jobLeft + ' 个')
}

# ---------- 汇总 ----------
Write-Host ''
Write-Host '==== PASS/FAIL 清单 ====' -ForegroundColor Cyan
$script:Results | Format-Table -AutoSize | Out-String -Width 200 | ForEach-Object { Write-Host $_ }
$pass = @($script:Results | Where-Object { $_.结果 -eq 'PASS' }).Count
Write-Host ("合计: " + $pass + " PASS / " + $script:Failures + " FAIL   (临时目录 " + $tmpRoot + ")")
if($script:Failures){ Write-Host 'RESULT: FAIL' -ForegroundColor Red; exit 1 } else { Write-Host 'RESULT: PASS' -ForegroundColor Green; exit 0 }
