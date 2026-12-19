#Requires -Version 5.1
$ErrorActionPreference = 'Stop'

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $RootDir '.venv'
$VenvPy = Join-Path $VenvDir 'Scripts\python.exe'
$VenvPip = Join-Path $VenvDir 'Scripts\pip.exe'
$ReqFile = Join-Path $RootDir 'client\requirements.txt'
$DlDir = Join-Path $RootDir 'downloads'
$OcDir = Join-Path $RootDir 'openconnect'
$OcInstaller = Join-Path $DlDir 'openconnect-gui-1.6.2-win64.exe'
$OcUrl = 'https://www.infradead.org/openconnect-gui/download/openconnect-gui-1.6.2-win64.exe'
$VpncScript = Join-Path $OcDir 'vpnc-script-uofg.js'

Write-Host '=== 1. 检查 Python 并创建虚拟环境 ===' -ForegroundColor Cyan
$pyCmd = $null
foreach ($name in @('python', 'py')) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if ($cmd) {
        try {
            $ver = & $cmd.Source --version 2>&1
            if ($LASTEXITCODE -eq 0 -and "$ver" -match 'Python 3\.(\d+)') {
                if ([int]$Matches[1] -ge 10) {
                    $pyCmd = $cmd.Source
                    Write-Host "找到 $ver ($pyCmd)"
                    break
                }
            }
        } catch {}
    }
}
if (-not $pyCmd) {
    $fallback = Join-Path $env:LOCALAPPDATA 'Programs\Python\Python312\python.exe'
    if (Test-Path $fallback) {
        $pyCmd = $fallback
        Write-Host "找到 Python ($pyCmd)"
    } else {
        throw '未找到 Python 3.10+。请先运行: winget install Python.Python.3.12'
    }
}

if (-not (Test-Path $VenvPy)) {
    Write-Host '正在创建 .venv 虚拟环境...'
    & $pyCmd -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) { throw '创建 .venv 失败' }
}

Write-Host '正在安装 playwright（复用系统自带 Microsoft Edge，无需额外下载 Chromium）...'
& $VenvPip install -r $ReqFile
if ($LASTEXITCODE -ne 0) { throw '安装 Python 依赖失败' }

Write-Host ''
Write-Host '=== 2. 下载并解包 OpenConnect + Wintun（无需 WSL2 / 无需重启）===' -ForegroundColor Cyan
New-Item -ItemType Directory -Force $DlDir | Out-Null
New-Item -ItemType Directory -Force $OcDir | Out-Null

if (-not (Test-Path $OcInstaller)) {
    Write-Host "正在下载 $OcUrl ..."
    curl.exe -fSL $OcUrl -o $OcInstaller
    if ($LASTEXITCODE -ne 0) { throw '下载 openconnect-gui-1.6.2-win64.exe 失败' }
} else {
    Write-Host '已存在安装包，跳过下载。'
}

$sevenZip = @(
    (Get-Command 7z -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source),
    "$env:ProgramFiles\7-Zip\7z.exe",
    "${env:ProgramFiles(x86)}\7-Zip\7z.exe",
    "$env:LOCALAPPDATA\Programs\7-Zip\7z.exe"
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1

if (-not $sevenZip) {
    Write-Host '未检测到 7-Zip，正在尝试通过 winget 安装...'
    winget install --id 7zip.7zip -e --source winget --accept-package-agreements --accept-source-agreements
    $sevenZip = @(
        (Get-Command 7z -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source),
        "$env:ProgramFiles\7-Zip\7z.exe",
        "${env:ProgramFiles(x86)}\7-Zip\7z.exe",
        "$env:LOCALAPPDATA\Programs\7-Zip\7z.exe"
    ) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
    if (-not $sevenZip) { throw '未找到 7z.exe，请先手动安装 7-Zip 后重试。' }
}

$vpncBackup = $null
if (Test-Path $VpncScript) {
    $vpncBackup = [System.IO.File]::ReadAllBytes($VpncScript)
}

Write-Host '正在解包 OpenConnect 与 Wintun 到 openconnect\ ...'
& $sevenZip x -y "-o$OcDir" $OcInstaller | Out-Null
if ($LASTEXITCODE -ne 0) { throw '解包 openconnect-gui 安装包失败' }

if ($null -ne $vpncBackup) {
    [System.IO.File]::WriteAllBytes($VpncScript, $vpncBackup)
}

Write-Host ''
Write-Host '=== 3. 验证环境文件 ===' -ForegroundColor Cyan
$required = @(
    $VenvPy,
    (Join-Path $OcDir 'openconnect.exe'),
    (Join-Path $OcDir 'wintun.dll'),
    $VpncScript
)
$missing = $required | Where-Object { -not (Test-Path $_) }
if ($missing) {
    throw ("缺少以下文件:`n  " + ($missing -join "`n  "))
}

Write-Host '环境准备完成！' -ForegroundColor Green
Write-Host '下一步：'
Write-Host '  1. 在 Clash Verge Rev 中新建本地配置，导入 uofg-clash-profile.yaml 并切换到该配置'
Write-Host '  2. 双击运行 start_uofg_vpn.bat，按提示完成 Edge SSO 登录与 UAC 提权即可使用'
