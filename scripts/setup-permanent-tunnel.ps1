$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DataDir  = Join-Path $env:USERPROFILE ".gemini-hyperhub"
$CfgPath  = Join-Path $DataDir "config.json"
$YmlPath  = Join-Path $DataDir "tunnel-config.yml"
$env:Path = "$([Environment]::GetEnvironmentVariable('Path','Machine'));$([Environment]::GetEnvironmentVariable('Path','User'));$env:ProgramFiles\nodejs"

if (-not (Test-Path $CfgPath)) { throw "请先双击运行【一键安装部署.bat】完成初始化！" }
$Cfg  = Get-Content $CfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
$Port = if ($Cfg.port) { $Cfg.port } else { 28790 }

Write-Host ""
Write-Host "=== 配置永久固定 HTTPS 通道（v4.0 原生 WebSocket 隧道彻底免 429/530） ===" -ForegroundColor Cyan
Write-Host "  [1] 免费 Cloudflare Worker DO WebSocket 反向直连（推荐：支持浏览器 OAuth 一键登录免手填 Token / 预填权限链接）" -ForegroundColor Green
Write-Host "  [2] Tailscale Funnel（免买域名，完全无需 Cloudflare 账号与 API Key，生成 *.ts.net 地址）"
Write-Host "  [3] Cloudflare 命名隧道（适合已拥有正式域名的用户）"
$Choice = Read-Host "请选择模式 (输入 1 / 2 / 3，直接回车默认选 1)"

if (-not $Choice -or $Choice.Trim() -eq "1") {
  $env:HH_LOCALE = "zh-CN"
  & node (Join-Path $PSScriptRoot "setup-worker-relay.mjs")
  if ($LASTEXITCODE -ne 0) { throw "Cloudflare Worker 隧道配置未完成。" }
  $Cfg = Get-Content $CfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
  $PermanentUrl = "$($Cfg.workerRelay.workerUrl)$($Cfg.secretPath)"
} elseif ($Choice.Trim() -eq "2") {
  if (-not (Get-Command tailscale -ErrorAction SilentlyContinue)) {
    throw "未检测到 tailscale 命令，请先安装登录 Tailscale (https://tailscale.com/) 或重新运行选择模式 1。"
  }
  $StatusJson = (& tailscale status --json) | ConvertFrom-Json
  $DnsName = ([string]$StatusJson.Self.DNSName).TrimEnd(".")
  if (-not $DnsName.EndsWith(".ts.net")) { throw "未能获取 Tailscale MagicDNS 域名，请确认 Tailscale 已登录。" }
  Write-Host "正在开启 Tailscale Funnel (端口 $Port)..." -ForegroundColor Yellow
  & tailscale funnel --bg $Port
  $Cfg | Add-Member -NotePropertyName "tunnelMode" -NotePropertyValue "tailscale" -Force
  $Cfg | Add-Member -NotePropertyName "publicDomain" -NotePropertyValue $DnsName -Force
  $Cfg.PSObject.Properties.Remove("workerRelay")
  $Cfg | Add-Member -NotePropertyName "disableTunnel" -NotePropertyValue $false -Force
  $Cfg | ConvertTo-Json -Depth 6 | Set-Content -Path $CfgPath -Encoding UTF8
  $PermanentUrl = "https://$DnsName$($Cfg.secretPath)"
} else {
  $CfBin = if ($Cfg.cloudflaredPath -and (Test-Path $Cfg.cloudflaredPath)) { $Cfg.cloudflaredPath } else { Join-Path $RepoRoot "vendor\win64\cloudflared.exe" }
  if (-not (Test-Path $CfBin)) { $CfBin = "cloudflared" }
  $Domain = (Read-Host "请输入托管在 Cloudflare 的子域名（例如 mcp.yourdomain.com）").Trim().ToLower()
  if (-not $Domain) { throw "域名不能为空。" }
  & $CfBin tunnel login
  $TunnelName = if ($Cfg.tunnelName) { $Cfg.tunnelName } else { "gemini-hub" }
  try { & $CfBin tunnel create $TunnelName } catch {}
  & $CfBin tunnel route dns --overwrite-dns $TunnelName $Domain
  $CredJson = Get-ChildItem -Path (Join-Path $env:USERPROFILE ".cloudflared") -Filter "*.json" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if (-not $CredJson) { throw "未找到 Cloudflare 隧道凭证 JSON。" }
  $Yml = @("tunnel: $($CredJson.BaseName)", "credentials-file: $($CredJson.FullName)", "ingress:", "  - hostname: $Domain", "    service: http://127.0.0.1:$Port", "  - service: http_status:404") -join "`r`n"
  Set-Content -Path $YmlPath -Value $Yml -Encoding UTF8
  $Cfg | Add-Member -NotePropertyName "tunnelMode" -NotePropertyValue "cloudflare" -Force
  $Cfg | Add-Member -NotePropertyName "publicDomain" -NotePropertyValue $Domain -Force
  $Cfg | Add-Member -NotePropertyName "tunnelName" -NotePropertyValue $TunnelName -Force
  $Cfg.PSObject.Properties.Remove("workerRelay")
  $Cfg | Add-Member -NotePropertyName "disableTunnel" -NotePropertyValue $false -Force
  $Cfg | ConvertTo-Json -Depth 6 | Set-Content -Path $CfgPath -Encoding UTF8
  $PermanentUrl = "https://$Domain$($Cfg.secretPath)"
}

Set-Content -Path (Join-Path $DataDir "current-public-url.txt") -Value $PermanentUrl -Encoding UTF8
Write-Host ""
Write-Host "正在重启后台守护服务并建立持久隧道..." -ForegroundColor Yellow
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "stop-service.ps1") -Quiet
& (Get-Command node).Source (Join-Path $RepoRoot "bin\hyperhub.mjs") --daemon

for ($i = 0; $i -lt 24; $i++) {
  Start-Sleep -Milliseconds 500
  try {
    $st = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/api/local-state" -Headers @{ "x-hyperhub-token" = $Cfg.uiToken } -TimeoutSec 2
    if ($st -and $st.tunnelStatus -eq "connected") { break }
  } catch {}
}

try { Set-Clipboard -Value $PermanentUrl } catch {}
Write-Host ""
Write-Host "==============================================================" -ForegroundColor Green
Write-Host "  永久固定 HTTPS 地址已激活并自动复制到剪贴板：" -ForegroundColor Green
Write-Host "  $PermanentUrl" -ForegroundColor White
Write-Host "  只需去 Gemini Custom apps 粘贴保存这一次！" -ForegroundColor Yellow
Write-Host "  v4.0 原生 WebSocket 直连隧道已摆脱 trycloudflare.com 429 限流！" -ForegroundColor Cyan
Write-Host "==============================================================" -ForegroundColor Green