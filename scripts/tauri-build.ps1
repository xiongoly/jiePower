$ErrorActionPreference = 'Stop'
$env:Path = "$HOME\.cargo\bin;$env:Path"

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
  Write-Host "[ERROR] Rust / cargo not found. Run 'npm run doctor' for setup instructions." -ForegroundColor Red
  exit 1
}
& cargo tauri --version 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
  Write-Host "[ERROR] Tauri CLI v2 is not installed. Install it via:" -ForegroundColor Red
  Write-Host "        cargo install tauri-cli --version `"^2`"" -ForegroundColor Yellow
  exit 1
}

$tauriDir = Join-Path $PSScriptRoot '..\src-tauri'
Push-Location $tauriDir
try {
  & cargo tauri build
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
  Pop-Location
}

$releaseDir = Join-Path $tauriDir 'target\release'
$nsis = Get-ChildItem -Path (Join-Path $releaseDir 'bundle\nsis') -Filter '*-setup.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
$msi  = Get-ChildItem -Path (Join-Path $releaseDir 'bundle\msi')  -Filter '*.msi'       -ErrorAction SilentlyContinue | Select-Object -First 1
$exe  = Get-Item -Path (Join-Path $releaseDir 'jiepower-tauri.exe') -ErrorAction SilentlyContinue

Write-Host ""
Write-Host "=== JiePower Browser Build Complete ===" -ForegroundColor Green
if ($nsis) {
  $mb = [Math]::Round($nsis.Length / 1MB, 2)
  Write-Host ("  [Recommended] NSIS Installer : {0} ({1} MB)" -f $nsis.FullName, $mb) -ForegroundColor Cyan
}
if ($msi) {
  $mb = [Math]::Round($msi.Length / 1MB, 2)
  Write-Host ("  [Enterprise ] MSI Installer  : {0} ({1} MB)" -f $msi.FullName, $mb) -ForegroundColor Cyan
}
if ($exe) {
  $mb = [Math]::Round($exe.Length / 1MB, 2)
  Write-Host ("  [Standalone ] Executable     : {0} ({1} MB)" -f $exe.FullName, $mb) -ForegroundColor Gray
}
Write-Host ""
