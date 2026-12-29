$ErrorActionPreference = 'Continue'
$env:Path = "$HOME\.cargo\bin;$env:Path"

$missing = 0
$warnings = 0

function Write-Check([string]$Status, [string]$Name, [string]$Detail, [string]$Fix = '') {
  $color = switch ($Status) {
    'OK'   { 'Green' }
    'WARN' { 'Yellow' }
    default { 'Red' }
  }
  Write-Host ("[{0,-4}] {1,-26} {2}" -f $Status, $Name, $Detail) -ForegroundColor $color
  if ($Fix) {
    Write-Host ("       -> {0}" -f $Fix) -ForegroundColor DarkGray
  }
}

Write-Host ""
Write-Host "=== JiePower Browser Build Environment Doctor ===" -ForegroundColor Cyan
Write-Host ""

# 1. Windows x64
$is64 = [Environment]::Is64BitOperatingSystem
$osVer = [Environment]::OSVersion.Version
if ($is64 -and $osVer.Major -ge 10) {
  $winName = if ($osVer.Build -ge 22000) { 'Windows 11' } else { 'Windows 10' }
  Write-Check 'OK' 'Windows OS' "$winName (Build $($osVer.Build), x64)"
} else {
  $missing++
  Write-Check 'FAIL' 'Windows OS' "Unsupported OS ($osVer, 64-bit=$is64)" 'Windows 10 (1809+) or Windows 11 x64 is required.'
}

# 2. Node.js 20+
$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if ($nodeCmd) {
  $nodeVer = (& node -v 2>$null).Trim()
  $major = 0
  if ($nodeVer -match '^v(\d+)') { $major = [int]$Matches[1] }
  if ($major -ge 20) {
    Write-Check 'OK' 'Node.js' $nodeVer
  } else {
    $missing++
    Write-Check 'FAIL' 'Node.js' "$nodeVer (requires v20+)" 'winget install OpenJS.NodeJS.LTS'
  }
} else {
  $missing++
  Write-Check 'FAIL' 'Node.js' 'Not found' 'winget install OpenJS.NodeJS.LTS'
}

# 3. npm
$npmCmd = Get-Command npm -ErrorAction SilentlyContinue
if ($npmCmd) {
  $npmVer = (& npm -v 2>$null).Trim()
  Write-Check 'OK' 'npm' "v$npmVer"
} else {
  $missing++
  Write-Check 'FAIL' 'npm' 'Not found' 'Included with Node.js LTS (winget install OpenJS.NodeJS.LTS)'
}

# 4. Rust (rustc + cargo)
$rustcCmd = Get-Command rustc -ErrorAction SilentlyContinue
$cargoCmd = Get-Command cargo -ErrorAction SilentlyContinue
if ($rustcCmd -and $cargoCmd) {
  $rustcVer = (& rustc -V 2>$null).Trim()
  Write-Check 'OK' 'Rust Toolchain' $rustcVer
} else {
  $missing++
  Write-Check 'FAIL' 'Rust Toolchain' 'Not found' 'winget install Rustlang.Rustup  (then restart terminal)'
}

# 5. Tauri CLI v2
$tauriOk = $false
if ($cargoCmd) {
  $tauriVer = (& cargo tauri --version 2>$null)
  if ($LASTEXITCODE -eq 0 -and $tauriVer) {
    $tauriOk = $true
    Write-Check 'OK' 'Tauri CLI' ($tauriVer | Select-Object -First 1).ToString().Trim()
  }
}
if (-not $tauriOk) {
  $missing++
  Write-Check 'FAIL' 'Tauri CLI' 'Not installed' 'cargo install tauri-cli --version "^2"'
}

# 6. Visual Studio C++ Build Tools (MSVC)
$msvcPath = ''
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (Test-Path $vswhere) {
  $found = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
  if ($found) { $msvcPath = ($found | Select-Object -First 1).ToString().Trim() }
}
if ($msvcPath) {
  Write-Check 'OK' 'MSVC C++ Build Tools' $msvcPath
} elseif (Get-Command link.exe -ErrorAction SilentlyContinue) {
  Write-Check 'OK' 'MSVC C++ Build Tools' 'link.exe found in PATH'
} else {
  $missing++
  Write-Check 'FAIL' 'MSVC C++ Build Tools' 'Not detected' 'winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"'
}

# 7. WebView2 Runtime
$wv2Keys = @(
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}',
  'HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}',
  'HKCU:\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
)
$wv2Ver = ''
foreach ($k in $wv2Keys) {
  if (Test-Path $k) {
    $pv = (Get-ItemProperty -Path $k -Name pv -ErrorAction SilentlyContinue).pv
    if ($pv -and $pv -ne '0.0.0.0') { $wv2Ver = $pv; break }
  }
}
if ($wv2Ver) {
  Write-Check 'OK' 'WebView2 Runtime' "v$wv2Ver"
} else {
  $warnings++
  Write-Check 'WARN' 'WebView2 Runtime' 'Not detected (NSIS installer bundles bootstrapper)' 'winget install Microsoft.EdgeWebView2Runtime'
}

# 8. Frontend node_modules
$root = Split-Path -Parent $PSScriptRoot
if (Test-Path (Join-Path $root 'node_modules')) {
  Write-Check 'OK' 'Frontend Dependencies' 'node_modules present'
} else {
  $warnings++
  Write-Check 'WARN' 'Frontend Dependencies' 'node_modules not installed yet' 'npm install'
}

Write-Host ""
if ($missing -eq 0) {
  Write-Host "Environment ready! Run 'npm run tauri:dev' to start or 'npm run tauri:build' to package installers." -ForegroundColor Green
  exit 0
} else {
  Write-Host "Found $missing missing requirement(s). Install the items marked [FAIL] above, restart your terminal, and re-run 'npm run doctor'." -ForegroundColor Red
  exit 1
}
