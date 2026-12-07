param([switch]$Quiet)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$Port = 28790
$CfgPath = Join-Path $env:USERPROFILE ".gemini-hyperhub\config.json"
if (Test-Path $CfgPath) {
  try { $Port = [int]((Get-Content $CfgPath -Raw -Encoding UTF8 | ConvertFrom-Json).port) } catch {}
  if (-not $Port) { $Port = 28790 }
}
Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
  Select-Object -ExpandProperty OwningProcess -Unique | Where-Object { $_ -gt 4 } |
  ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
  ($_.Name -eq 'node.exe' -and ($_.CommandLine -like '*hyperhub*' -or $_.CommandLine -like '*server.mjs*')) -or
  ($_.Name -eq 'cloudflared.exe' -and ($_.CommandLine -like "*$Port*" -or $_.CommandLine -like '*gemini-hyperhub*')) -or
  ($_.Name -eq 'cua-driver.exe' -and $_.CommandLine -like '*serve*') -or
  ($_.Name -like 'AutoHotkey*' -and $_.CommandLine -like '*gemini_hyperhub_automount*')
} | ForEach-Object {
  Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
  if (-not $Quiet) { Write-Host "Stopped: $($_.Name) (PID=$($_.ProcessId))" -ForegroundColor Yellow }
}
if (-not $Quiet) { Write-Host "Gemini HyperHub daemon, tunnel, CUA driver, and AutoHotkey stopped." -ForegroundColor Green }
