#Requires -Version 5.1
<#
.SYNOPSIS
    NetFix 构建脚本：生成图标 + 调用系统自带的 csc.exe 编译 NetFix.exe（无需安装 SDK）
.DESCRIPTION
    步骤：
      1. 自动探测 .NET Framework 自带的 csc.exe（Framework64 -> Framework -> PATH）
      2. 生成 src\NetFix.ico（-NoIcon 可跳过）
      3. 编译 src\NetFixUI.cs，把 NetFix.ps1 作为资源内嵌，并写入版本信息
      4. 打印版本 / 大小；加 -Release 时打包到 release\ 并生成 SHA256SUMS.txt
    同时兼容 PowerShell 7（pwsh）与 Windows PowerShell 5.1（powershell.exe）。
.PARAMETER NoIcon
    跳过图标生成。若已存在 src\NetFix.ico 则继续使用，否则编译出的 exe 不带图标。
.PARAMETER Version
    版本号。默认从 NetFix.ps1 的 $script:EngineVersion 读取。
.PARAMETER Release
    编译成功后生成 release\NetFix-v<版本>-win-x64.zip 与 release\SHA256SUMS.txt。
.EXAMPLE
    pwsh -File build.ps1 -Release
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File build.ps1
#>
[CmdletBinding()]
param(
    [switch]$NoIcon,
    [string]$Version,
    [switch]$Release
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$src = Join-Path $root 'src'
$out = Join-Path $root 'NetFix.exe'
$ico = Join-Path $src 'NetFix.ico'
$ps1 = Join-Path $root 'NetFix.ps1'
$cs = Join-Path $src 'NetFixUI.cs'
$manifest = Join-Path $src 'app.manifest'

function Step { param($m) Write-Host ''; Write-Host ("==> " + $m) -ForegroundColor Cyan }
function Ok   { param($m) Write-Host ("  [OK]   " + $m) -ForegroundColor Green }
function Info { param($m) Write-Host ("  [INFO] " + $m) -ForegroundColor DarkGray }
function Fail { param($m) Write-Host ("  [FAIL] " + $m) -ForegroundColor Red }

# 探测 csc.exe：Framework64 -> Framework -> PATH（Roslyn/MSBuild 作为兜底）
function Find-Csc {
    $candidates = New-Object System.Collections.Generic.List[string]
    $win = $env:WINDIR
    if (-not $win) { $win = $env:SystemRoot }
    if ($win) {
        foreach ($d in 'Framework64', 'Framework') {
            $base = Join-Path $win ('Microsoft.NET\' + $d)
            $v4 = Join-Path $base 'v4.0.30319\csc.exe'
            if (Test-Path -LiteralPath $v4) { $candidates.Add($v4) }
            # 其他 v4.x 版本目录（按版本号降序兜底）
            if (Test-Path -LiteralPath $base) {
                Get-ChildItem -LiteralPath $base -Directory -Filter 'v4.*' -ErrorAction SilentlyContinue |
                    Sort-Object Name -Descending | ForEach-Object {
                        $c = Join-Path $_.FullName 'csc.exe'
                        if ((Test-Path -LiteralPath $c) -and ($c -ne $v4)) { $candidates.Add($c) }
                    }
            }
        }
    }
    $cmd = Get-Command csc.exe -ErrorAction SilentlyContinue
    if ($cmd) { $candidates.Add($cmd.Source) }
    foreach ($c in $candidates) { if ($c -and (Test-Path -LiteralPath $c)) { return $c } }
    return $null
}

# 按 Windows 命令行规则给单个参数加引号（路径含空格 / 引号 / 末尾反斜杠都安全）
function Quote-Arg {
    param([string]$a)
    if ($a -ne '' -and $a -notmatch '[\s"]') { return $a }
    $a = [regex]::Replace($a, '(\\*)"', '$1$1\"')
    $a = [regex]::Replace($a, '(\\+)$', '$1$1')
    return '"' + $a + '"'
}

# 运行 csc：stdout/stderr 按 UTF-8 解码（配合 /utf8output），不受控制台 GBK 代码页影响
function Invoke-Csc {
    param([string]$Exe, [string[]]$Arguments)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = (($Arguments | ForEach-Object { Quote-Arg $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding -ArgumentList $false
    $psi.StandardErrorEncoding = New-Object System.Text.UTF8Encoding -ArgumentList $false
    $p = [System.Diagnostics.Process]::Start($psi)
    $errTask = $p.StandardError.ReadToEndAsync()
    $stdout = $p.StandardOutput.ReadToEnd()
    $stderr = $errTask.Result
    $p.WaitForExit()
    return [pscustomobject]@{ ExitCode = $p.ExitCode; Output = $stdout; Error = $stderr }
}

# 把 csc 原始报错翻译成可读提示
function Get-CscHint {
    param([string]$Text)
    if ($Text -match 'CS0016|being used by another process|正在使用') { return 'NetFix.exe 正被其他程序占用，请先关闭正在运行的 NetFix.exe 再编译' }
    if ($Text -match 'CS1002|CS1513|CS1518|CS1519|CS1022') { return '源码语法不完整（src\NetFixUI.cs 可能正在编辑中），请等修改完成后再编译' }
    if ($Text -match 'CS0006|CS2001') { return '编译器找不到某个输入文件，请检查 src\ 目录与 NetFix.ps1 是否存在' }
    return ''
}

try {
    Write-Host 'NetFix build' -ForegroundColor White

    # ---- 0. 检查输入 ----
    foreach ($f in $cs, $manifest, $ps1) {
        if (-not (Test-Path -LiteralPath $f)) { throw ('缺少文件: ' + $f) }
    }
    $running = @(Get-Process -Name 'NetFix' -ErrorAction SilentlyContinue)
    if ($running.Count -gt 0) {
        throw ('NetFix.exe 正在运行（PID: ' + (($running | ForEach-Object { $_.Id }) -join ', ') + '），请先关闭它再编译')
    }

    # ---- 1. 版本号：默认取 NetFix.ps1 的 EngineVersion ----
    if (-not $Version) {
        $m = [regex]::Match((Get-Content -LiteralPath $ps1 -Raw), 'EngineVersion\s*=\s*''([^'']+)''')
        if ($m.Success) { $Version = $m.Groups[1].Value } else { $Version = '0.0.0' }
    }
    $parts = @([regex]::Matches($Version, '\d+') | ForEach-Object { [Math]::Min(65535, [int]$_.Value) })
    while ($parts.Count -lt 4) { $parts += 0 }
    $asmVer = (@($parts) | Select-Object -First 4) -join '.'
    $mCs = [regex]::Match((Get-Content -LiteralPath $cs -Raw), 'Engine\.Version\s*=\s*"([^"]+)"')

    # ---- 2. 探测 csc ----
    Step '探测 csc.exe'
    $csc = Find-Csc
    if (-not $csc) {
        throw '未找到 csc.exe。请确认已安装 .NET Framework 4.x（「启用或关闭 Windows 功能」中勾选 .NET Framework 4.8），或安装 .NET Framework 4.x Developer Pack'
    }
    Ok ('csc: ' + $csc)
    Info ('csc 版本: ' + [System.Diagnostics.FileVersionInfo]::GetVersionInfo($csc).FileVersion)

    # ---- 3. 生成图标（256/48/32，标准 BMP/DIB 格式 ICO，旧 csc 资源编译器兼容）----
    Step '生成图标'
    if ($NoIcon) {
        Info '已跳过图标生成 (-NoIcon)'
    } else {
        Add-Type -AssemblyName System.Drawing
        function New-IcoDib([int]$size) {
            $bmp = New-Object System.Drawing.Bitmap $size, $size
            $g = [System.Drawing.Graphics]::FromImage($bmp)
            $g.SmoothingMode = 'AntiAlias'; $g.TextRenderingHint = 'AntiAliasGridFit'
            $g.Clear([System.Drawing.Color]::Transparent)
            $m = [Math]::Max(1, [int]($size / 32))
            $rect = New-Object System.Drawing.Rectangle $m, $m, ($size - 2 * $m), ($size - 2 * $m)
            $d = [int]($size * 0.27)
            $gp = New-Object System.Drawing.Drawing2D.GraphicsPath
            $gp.AddArc($rect.X, $rect.Y, $d, $d, 180, 90); $gp.AddArc($rect.Right - $d, $rect.Y, $d, $d, 270, 90)
            $gp.AddArc($rect.Right - $d, $rect.Bottom - $d, $d, $d, 0, 90); $gp.AddArc($rect.X, $rect.Bottom - $d, $d, $d, 90, 90); $gp.CloseFigure()
            $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, ([System.Drawing.Color]::FromArgb(0x25, 0x63, 0xEB)), ([System.Drawing.Color]::FromArgb(0x3B, 0x82, 0xF6)), 45.0
            $g.FillPath($brush, $gp)
            $font = New-Object System.Drawing.Font 'Segoe UI', ($size * 0.62), ([System.Drawing.FontStyle]::Bold), ([System.Drawing.GraphicsUnit]::Pixel)
            $sf = New-Object System.Drawing.StringFormat; $sf.Alignment = 'Center'; $sf.LineAlignment = 'Center'
            $g.DrawString('N', $font, [System.Drawing.Brushes]::White, (New-Object System.Drawing.RectangleF 0, 0, $size, $size), $sf)
            $dot = [int]($size * 0.17); $dx = $size - $dot - [int]($size * 0.10); $dy = [int]($size * 0.10)
            $g.FillEllipse((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(34, 197, 94))), $dx, $dy, $dot, $dot)

            # 32bpp BGRA 像素，自底向上写入 BITMAPINFOHEADER 格式（高度按 ICO 规范 x2）
            $rect = New-Object System.Drawing.Rectangle 0, 0, $size, $size
            $bd = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
            $stride = $bd.Stride
            $pix = New-Object byte[] ($stride * $size)
            [System.Runtime.InteropServices.Marshal]::Copy($bd.Scan0, $pix, 0, $pix.Length)
            $bmp.UnlockBits($bd)
            $g.Dispose(); $bmp.Dispose()

            $ms = New-Object System.IO.MemoryStream; $w = New-Object System.IO.BinaryWriter $ms
            $w.Write([uint32]40); $w.Write([int32]$size); $w.Write([int32]($size * 2)); $w.Write([uint16]1); $w.Write([uint16]32)
            $w.Write([uint32]0); $w.Write([uint32]($size * $size * 4)); $w.Write([int32]0); $w.Write([int32]0); $w.Write([uint32]0); $w.Write([uint32]0)
            for ($y = $size - 1; $y -ge 0; $y--) { $w.Write($pix, $y * $stride, $size * 4) }
            $maskRow = [int]([Math]::Ceiling($size / 32.0)) * 4
            $w.Write((New-Object byte[] ($maskRow * $size)), 0, $maskRow * $size)
            $w.Flush(); $bytes = $ms.ToArray(); $w.Dispose(); $ms.Dispose()
            return ,$bytes   # 逗号防止 PowerShell 把 byte[] 拆成逐个对象
        }
        $sizes = 256, 48, 32
        $dibs = @{}; foreach ($s in $sizes) { $dibs[$s] = New-IcoDib $s }
        $ms = New-Object System.IO.MemoryStream; $w = New-Object System.IO.BinaryWriter $ms
        $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
        $offset = 6 + 16 * $sizes.Count
        foreach ($s in $sizes) {
            $b = $dibs[$s]; $dim = if ($s -ge 256) { 0 } else { $s }
            $w.Write([byte]$dim); $w.Write([byte]$dim)
            $w.Write([byte]0); $w.Write([byte]0); $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$b.Length); $w.Write([uint32]$offset)
            $offset += $b.Length
        }
        foreach ($s in $sizes) { $w.Write($dibs[$s]) }
        $w.Flush(); [System.IO.File]::WriteAllBytes($ico, $ms.ToArray()); $w.Dispose(); $ms.Dispose()
        Ok ('图标: ' + $ico)
    }
    $useIcon = Test-Path -LiteralPath $ico
    if (-not $useIcon) { Info ('未找到 ' + $ico + '，exe 将不带图标') }

    # ---- 4. 编译（嵌入 NetFix.ps1 作为资源，写入版本信息）----
    Step '编译 NetFix.exe'
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ('netfix-build-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmpDir | Out-Null
    try {
        $asmInfo = Join-Path $tmpDir 'AssemblyInfo.cs'
        $asmText = @"
using System.Reflection;
[assembly: AssemblyTitle("NetFix")]
[assembly: AssemblyDescription("NetFix - network repair tool after VPN / proxy leftovers")]
[assembly: AssemblyProduct("NetFix")]
[assembly: AssemblyVersion("$asmVer")]
[assembly: AssemblyFileVersion("$asmVer")]
"@
        [System.IO.File]::WriteAllText($asmInfo, $asmText, (New-Object System.Text.UTF8Encoding -ArgumentList $true))

        $refs = '/r:System.dll', '/r:System.Core.dll', '/r:System.Drawing.dll', '/r:System.Windows.Forms.dll', '/r:System.Web.Extensions.dll'
        $cscArgs = @('/nologo', '/utf8output', '/target:winexe', '/optimize+', '/warn:0', "/out:$out", "/win32manifest:$manifest", "/resource:$ps1,NetFix.ps1") + $refs + @($asmInfo, $cs)
        if ($useIcon) { $cscArgs = @("/win32icon:$ico") + $cscArgs }

        $r = Invoke-Csc -Exe $csc -Arguments $cscArgs
        $cscLines = @(($r.Output + "`n" + $r.Error).Trim() -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
        foreach ($line in $cscLines) { Write-Host ('        ' + $line) -ForegroundColor Yellow }
        if ($r.ExitCode -ne 0) {
            $hint = Get-CscHint ($r.Output + ' ' + $r.Error)
            if ($hint) { Info $hint }
            throw ('csc 编译失败（退出码 ' + $r.ExitCode + '），详见上方编译器输出')
        }
    } finally {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    # ---- 5. 结果 ----
    if (-not (Test-Path -LiteralPath $out)) { throw ('编译器未报错但没有生成 ' + $out) }
    $fi = Get-Item -LiteralPath $out
    $fv = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($out)
    Ok ('版本: ' + $Version + '（文件版本 ' + $fv.FileVersion + '）')
    Ok ('大小: ' + $fi.Length.ToString('N0') + ' 字节（' + [Math]::Round($fi.Length / 1KB) + ' KB）')
    Ok ('输出: ' + $out)
    Ok ('csc: ' + $csc)
    if ($mCs.Success -and ($mCs.Groups[1].Value -ne $Version)) {
        Write-Warning ('版本号不一致：NetFix.ps1 = ' + $Version + '，NetFixUI.cs = ' + $mCs.Groups[1].Value)
    }

    # ---- 6. 发布打包（可选）----
    if ($Release) {
        Step '打包 release'
        $rel = Join-Path $root 'release'
        if (-not (Test-Path -LiteralPath $rel)) { New-Item -ItemType Directory -Path $rel | Out-Null }
        $files = @('NetFix.exe', 'NetFix.ps1', 'NetFix.bat', 'NetFix-Diag.bat', 'README.md')
        foreach ($f in $files) {
            if (-not (Test-Path -LiteralPath (Join-Path $root $f))) { throw ('缺少发布文件: ' + $f) }
        }
        $zipName = 'NetFix-v' + $Version + '-win-x64.zip'
        $zip = Join-Path $rel $zipName
        if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
        Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
        $archive = [System.IO.Compression.ZipFile]::Open($zip, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($f in $files) {
                [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, (Join-Path $root $f), $f, [System.IO.Compression.CompressionLevel]::Optimal)
            }
        } finally { $archive.Dispose() }

        $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
        $sumPath = Join-Path $rel 'SHA256SUMS.txt'
        # 标准格式：<sha256> *<文件名>，可直接用 sha256sum -c SHA256SUMS.txt 校验
        Set-Content -LiteralPath $sumPath -Value ($hash + ' *' + $zipName) -Encoding Ascii
        Ok ('压缩包: ' + $zip + '（' + (Get-Item -LiteralPath $zip).Length.ToString('N0') + ' 字节，' + $files.Count + ' 个文件）')
        Ok ('SHA256: ' + $hash)
        Ok ('校验文件: ' + $sumPath)
    }

    Write-Host ''
    Write-Host '构建完成' -ForegroundColor Green
    exit 0
}
catch {
    Write-Host ''
    Fail $_.Exception.Message
    if ($_.ScriptStackTrace) { Info $_.ScriptStackTrace }
    Write-Host '构建失败' -ForegroundColor Red
    exit 1
}
