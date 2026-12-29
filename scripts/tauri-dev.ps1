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

Push-Location (Join-Path $PSScriptRoot '..\src-tauri')
try {
  & cargo tauri dev
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
  Pop-Location
}
