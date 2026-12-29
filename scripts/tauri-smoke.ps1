param(
  [switch]$UseDefaultData
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'src-tauri\target\release\jiepower-tauri.exe'
$userData = Join-Path $root '.tmp-tauri-smoke-user-data'

if (!(Test-Path $exe)) {
  throw "Tauri executable not found: $exe"
}

New-Item -ItemType Directory -Force -Path $userData | Out-Null
$previousUserData = $env:JIEPOWER_USER_DATA_DIR
if (!$UseDefaultData) {
  $env:JIEPOWER_USER_DATA_DIR = $userData
} else {
  Remove-Item Env:JIEPOWER_USER_DATA_DIR -ErrorAction SilentlyContinue
}
$process = Start-Process -FilePath $exe -WorkingDirectory $root -PassThru -WindowStyle Hidden
try {
  Start-Sleep -Seconds 3
  if ($process.HasExited) {
    throw "Tauri process exited early with code $($process.ExitCode)"
  }
  Write-Output "Tauri launch: PASS (PID $($process.Id))"
  Write-Output "WebView2 host: PASS (process remained alive for 3 seconds)"
  if ($UseDefaultData) {
    Write-Output "User data directory: default Windows app data"
  } else {
    Write-Output "User data fixture: $userData"
  }
}
finally {
  if (!$process.HasExited) {
    & taskkill.exe /PID $process.Id /T /F | Out-Null
    Start-Sleep -Milliseconds 300
  }
  $env:JIEPOWER_USER_DATA_DIR = $previousUserData
  if (!$UseDefaultData -and (Test-Path -LiteralPath $userData)) {
    Remove-Item -Recurse -Force -LiteralPath $userData -ErrorAction SilentlyContinue
  }
}
