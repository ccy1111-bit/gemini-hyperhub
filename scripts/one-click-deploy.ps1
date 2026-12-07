$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$Host.UI.RawUI.WindowTitle = "Gemini HyperHub v4.0 - 一键安装部署 (中文版)"

$RepoRoot  = Split-Path -Parent $PSScriptRoot
$VendorDir = Join-Path $RepoRoot "vendor\win64"
$DataDir   = Join-Path $env:USERPROFILE ".gemini-hyperhub"

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "   Gemini HyperHub v4.0 - 一键安装部署（兼容离线包与纯源码）" -ForegroundColor Cyan
Write-Host "   51 项工具 + DO WebSocket 隧道 + OAuth 2.1 + 零剪贴板自动补挂" -ForegroundColor DarkCyan
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host ""

Get-ChildItem -Path $RepoRoot -Recurse -File -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

$env:Path = "$([Environment]::GetEnvironmentVariable('Path','Machine'));$([Environment]::GetEnvironmentVariable('Path','User'));$env:ProgramFiles\nodejs"
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  throw "未检测到 Node.js，请先安装 Node.js LTS (https://nodejs.org/) 后重新双击【一键安装部署.bat】。"
}
Write-Host "[1/5] Node.js 已就绪: $(node -v)" -ForegroundColor Green

$CfBin = @(
  (Join-Path $VendorDir "cloudflared.exe"),
  (Get-Command cloudflared -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue)
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1

$CuaBin = @(
  (Join-Path $VendorDir "cua-driver\cua-driver.exe"),
  (Join-Path $env:LOCALAPPDATA "Programs\Cua\cua-driver\bin\cua-driver.exe")
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1

$AhkBin = @(
  (Join-Path $VendorDir "AutoHotkey64.exe"),
  (Join-Path $env:ProgramFiles "AutoHotkey\v2\AutoHotkey64.exe"),
  (Join-Path $env:ProgramFiles "AutoHotkey\AutoHotkey64.exe"),
  (Join-Path $env:LOCALAPPDATA "Programs\AutoHotkey\v2\AutoHotkey64.exe"),
  (Get-Command AutoHotkey64.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue)
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1

$InitScript = Join-Path $PSScriptRoot "init-config.mjs"

Push-Location $RepoRoot
try {
  if (-not (Test-Path (Join-Path $RepoRoot "node_modules\@modelcontextprotocol\sdk"))) {
    Write-Host "[2/5] 正在安装 npm 依赖..." -ForegroundColor Yellow
    npm install --no-audit --no-fund --loglevel=error
  } else {
    Write-Host "[2/5] 本地依赖包已就绪！" -ForegroundColor Green
  }

  Write-Host "[3/5] 请在弹出的窗口中选择允许 Gemini 操作的本地代码或工作区目录（禁止选磁盘根目录或用户主目录）..." -ForegroundColor Yellow
  $SelectedDir = ""
  try {
    Add-Type -AssemblyName System.Windows.Forms
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    $dlg.Description = "选择允许 Gemini 读写的本地代码/工作区文件夹（之后可在中控台随时增删）"
    $dlg.ShowNewFolderButton = $true
    $topForm = New-Object System.Windows.Forms.Form
    $topForm.TopMost = $true
    if ($dlg.ShowDialog($topForm) -eq [System.Windows.Forms.DialogResult]::OK -and $dlg.SelectedPath) {
      $SelectedDir = $dlg.SelectedPath
    }
    $topForm.Dispose()
  } catch {}

  if (-not $SelectedDir) {
    $manual = Read-Host "也可直接输入本地工作区目录路径（直接回车保留已有配置）"
    if ($manual -and $manual.Trim()) { $SelectedDir = $manual.Trim() }
  }

  $DesktopDir = [Environment]::GetFolderPath("Desktop")
  $AddDesktop = "0"
  if ($DesktopDir -and (Test-Path $DesktopDir) -and ($SelectedDir.TrimEnd('\') -ine $DesktopDir.TrimEnd('\'))) {
    $ans = Read-Host "是否同时将「桌面 (Desktop)」加入授权白名单（方便直接让 Gemini 在桌面新建/整理文件）？[Y/n，回车默认 Y]"
    if (-not $ans -or $ans.Trim().ToLower() -ne "n") { $AddDesktop = "1" }
  }

  $env:HH_LOCALE = "zh-CN"
  $env:HH_SELECTED_DIR = $SelectedDir
  $env:HH_ADD_DESKTOP = $AddDesktop
  $env:HH_CF_BIN  = if ($CfBin)  { $CfBin }  else { "" }
  $env:HH_CUA_BIN = if ($CuaBin) { $CuaBin } else { "" }

  $RawInitOut = & node $InitScript
  $CfgLine = @($RawInitOut) | Where-Object { $_ -like "HH_CFG|*" } | Select-Object -Last 1
  if (-not $CfgLine) { throw "初始化配置失败: $($RawInitOut -join ' ')" }
  $parts   = ([string]$CfgLine).Trim() -split '\|', 4
  $Port    = [int]$parts[1]
  $UiToken = $parts[2]
  Write-Host "[3/5] 已授权本地工作区: $($parts[3])" -ForegroundColor Green

  Write-Host "[4/5] 正在重启后台守护服务与 HTTPS 隧道..." -ForegroundColor Yellow
  & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "stop-service.ps1") -Quiet

  $AhkScript  = Join-Path $PSScriptRoot "gemini_hyperhub_automount.ahk"
  $StartupDir = [Environment]::GetFolderPath("Startup")
  if ($AhkBin -and (Test-Path $AhkScript)) {
    Start-Process -FilePath $AhkBin -ArgumentList @("`"$AhkScript`"")
    try {
      $wsh = New-Object -ComObject WScript.Shell
      $lnk = $wsh.CreateShortcut((Join-Path $StartupDir "GeminiHyperHubAutoMount.lnk"))
      $lnk.TargetPath = $AhkBin
      $lnk.Arguments = "`"$AhkScript`""
      $lnk.WorkingDirectory = $PSScriptRoot
      $lnk.Save()
    } catch {}
    Write-Host "[4/5] AutoHotkey64 首轮无感自动补挂已启用（默认隐藏托盘图标，已加入开机自启）！" -ForegroundColor Green
  } else {
    Write-Host "[提示] 未检测到 AutoHotkey v2，已跳过桌面自动补挂（不影响 MCP 核心服务；安装 AutoHotkey v2 或使用离线完整包即可启用）。" -ForegroundColor Yellow
  }

  try {
    $wsh = New-Object -ComObject WScript.Shell
    $hubLnk = $wsh.CreateShortcut((Join-Path $StartupDir "GeminiHyperHubDaemon.lnk"))
    $hubLnk.TargetPath = (Get-Command node).Source
    $hubLnk.Arguments = "`"$(Join-Path $RepoRoot 'bin\hyperhub.mjs')`" --daemon"
    $hubLnk.WorkingDirectory = $RepoRoot
    $hubLnk.WindowStyle = 7
    $hubLnk.Save()
  } catch {}

  $DashUrl = "http://127.0.0.1:$Port/dashboard?token=$UiToken"
  & (Get-Command node).Source (Join-Path $RepoRoot "bin\hyperhub.mjs") --daemon

  Write-Host -NoNewline "[5/5] 正在协商建立公网 HTTPS 隧道 " -ForegroundColor Cyan
  $ReadyUrl = ""
  for ($i = 0; $i -lt 44; $i++) {
    Start-Sleep -Milliseconds 500
    Write-Host -NoNewline "." -ForegroundColor Cyan
    try {
      $st = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/api/local-state" -Headers @{ "x-hyperhub-token" = $UiToken } -TimeoutSec 2
      if ($st -and $st.tunnelUrl -and $st.tunnelUrl.StartsWith("https://")) {
        $ReadyUrl = $st.tunnelUrl
        break
      }
    } catch {}
  }
  Write-Host ""

  if ($ReadyUrl) { try { Set-Clipboard -Value $ReadyUrl } catch {} }
  Start-Process $DashUrl

  Write-Host ""
  Write-Host "==============================================================" -ForegroundColor Green
  if ($ReadyUrl) {
    Write-Host "  隧道已就绪！桌面端直连 MCP 地址已自动复制到剪贴板：" -ForegroundColor Green
    Write-Host "  $ReadyUrl" -ForegroundColor White
    Write-Host "  1) 打开 Gemini 桌面端 -> Custom apps -> 直接 Ctrl+V 粘贴保存；" -ForegroundColor Yellow
    Write-Host "  2) 如需永久固定网址并摆脱 429 限流，双击【配置永久固定域名(可选).bat】选模式 1；" -ForegroundColor Yellow
    Write-Host "  3) 按 Alt+G / Alt+Space 呼出客户端，新对话首轮回车自动补挂！" -ForegroundColor Cyan
  } else {
    Write-Host "  本地服务已启动！已打开本地中控台查看实时隧道状态: $DashUrl" -ForegroundColor Yellow
  }
  Write-Host "==============================================================" -ForegroundColor Green
} finally {
  Pop-Location
}