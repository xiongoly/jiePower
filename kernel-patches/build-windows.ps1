<#
.SYNOPSIS
    Automated Windows x64 build & packaging pipeline for JiePower-Chromium (Chromium 148.0.7778.215).
.DESCRIPTION
    1. Bootstraps depot_tools if not already in PATH
    2. Acquires Chromium 148 source via lightweight official `-lite.tar.xz` tarball (~1.2 GB, fast & low-disk)
       OR classic `depot_tools` (`fetch --nohooks chromium` + `gclient sync`) for persistent incremental VMs
    3. Injects `//third_party/jiepower:jiepower_stealth` and applies all C++ hooks & GN deps via `apply_patches.py --strict`
    4. Configures Release `args.gn` (open-source Chromium codecs by default; opt-in `-EnableProprietaryCodecs` for licensed commercial builds) and runs `autoninja`
    5. Packages portable `JiePower-Chromium-<tag>-win64.zip`, `SHA256SUMS.txt`, and `jiepower-kernel-manifest.json`
.EXAMPLE
    .\kernel-patches\build-windows.ps1 -WorkspaceDir "C:\jiepower-chromium-build" -ChromiumTag "148.0.7778.215" -SourceMode tarball
#>
param(
    [string]$WorkspaceDir = "C:\jiepower-chromium-build",
    [string]$ChromiumTag = "148.0.7778.215",
    [ValidateSet("tarball", "depot_tools")]
    [string]$SourceMode = "tarball",
    [string]$OutputDir = "$PSScriptRoot\..\dist-kernel",
    [switch]$SkipSync,
    [switch]$EnableProprietaryCodecs
)

$ErrorActionPreference = "Stop"

Write-Host "=== JiePower-Chromium Windows x64 Build Pipeline ===" -ForegroundColor Cyan
Write-Host "Workspace   : $WorkspaceDir"
Write-Host "Chromium    : $ChromiumTag"
Write-Host "SourceMode  : $SourceMode"
Write-Host "Output      : $OutputDir"

New-Item -ItemType Directory -Force -Path $WorkspaceDir | Out-Null
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

# 0. Bootstrap depot_tools automatically if missing
$DepotDir = Join-Path $WorkspaceDir "depot_tools"
if (-not (Get-Command gn -ErrorAction SilentlyContinue)) {
    if (-not (Test-Path (Join-Path $DepotDir "gn.bat"))) {
        Write-Host "[0/6] Bootstrapping depot_tools into $DepotDir..." -ForegroundColor Yellow
        $DepotZip = Join-Path $WorkspaceDir "depot_tools.zip"
        curl.exe -fSL --retry 3 "https://storage.googleapis.com/chrome-infra/depot_tools.zip" -o $DepotZip
        if ($LASTEXITCODE -ne 0) { throw "Failed to download depot_tools.zip" }
        Expand-Archive -Path $DepotZip -DestinationPath $DepotDir -Force
        Remove-Item -Force $DepotZip -ErrorAction SilentlyContinue
    }
    $env:PATH = "$DepotDir;$env:PATH"
}
$env:DEPOT_TOOLS_WIN_TOOLCHAIN = "0"

# Resolve Python 3 binary (depot_tools python3 or system python)
$PyCmd = if (Get-Command python3 -ErrorAction SilentlyContinue) { "python3" } elseif (Get-Command python -ErrorAction SilentlyContinue) { "python" } else { throw "Python 3 not found in PATH." }

foreach ($tool in @("git", "gn", "autoninja")) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "Required tool '$tool' not found in PATH even after depot_tools bootstrap. Install Git & Visual Studio 2022 C++ Build Tools + Windows 11 SDK."
    }
}

$SrcDir = Join-Path $WorkspaceDir "src"

# 1. Acquire Chromium source tree
if (-not (Test-Path (Join-Path $SrcDir "chrome\BUILD.gn"))) {
    if ($SourceMode -eq "tarball") {
        $TarName = "chromium-$ChromiumTag-lite.tar.xz"
        $TarUrl = "https://commondatastorage.googleapis.com/chromium-browser-official/$TarName"
        $TarPath = Join-Path $WorkspaceDir $TarName
        if (-not (Test-Path $TarPath)) {
            Write-Host "[1/6] Downloading official Chromium lite tarball ($TarUrl)..." -ForegroundColor Yellow
            curl.exe -fSL --retry 3 $TarUrl -o $TarPath
            if ($LASTEXITCODE -ne 0) { throw "Failed to download $TarUrl" }
        }
        Write-Host "[1/6] Extracting $TarName into $WorkspaceDir..." -ForegroundColor Yellow
        Push-Location $WorkspaceDir
        try {
            tar -xf $TarPath
            if ($LASTEXITCODE -ne 0) { throw "tar extraction failed" }
            $Extracted = Join-Path $WorkspaceDir "chromium-$ChromiumTag"
            if (Test-Path $Extracted) {
                if (Test-Path $SrcDir) { Remove-Item -Recurse -Force $SrcDir }
                Move-Item -Path $Extracted -Destination $SrcDir
            }
            Remove-Item -Force $TarPath -ErrorAction SilentlyContinue
        } finally {
            Pop-Location
        }
        # Fetch prebuilt Chromium Clang compiler & Rust/Node toolchain helpers needed for Windows official build
        Push-Location $SrcDir
        try {
            Write-Host "[1/6] Syncing Chromium Clang & build toolchain binaries..." -ForegroundColor Yellow
            & $PyCmd "tools\clang\scripts\update.py"
            if ($LASTEXITCODE -ne 0) { throw "clang update.py failed" }
            if (Test-Path "tools\rust\update_rust.py") {
                & $PyCmd "tools\rust\update_rust.py"
            }
            if (Test-Path "third_party\node\update_node_binaries") {
                & $PyCmd "build\util\lastchange.py" -o "build\util\LASTCHANGE" 2>$null
            }
        } finally {
            Pop-Location
        }
    } else {
        Write-Host "[1/6] Fetching Chromium source via depot_tools (first run takes ~30-60 min)..." -ForegroundColor Yellow
        Push-Location $WorkspaceDir
        try {
            fetch --nohooks chromium
            Set-Location $SrcDir
            git fetch origin "refs/tags/$ChromiumTag" --depth 1
            git checkout -b "jiepower-$ChromiumTag" FETCH_HEAD
            gclient sync --with_branch_heads --with_tags --no-history
        } finally {
            Pop-Location
        }
    }
} elseif (-not $SkipSync -and $SourceMode -eq "depot_tools") {
    Write-Host "[1/6] Existing Chromium src found at $SrcDir (running gclient runhooks)..." -ForegroundColor Green
    Push-Location $SrcDir
    try {
        gclient runhooks
    } finally {
        Pop-Location
    }
} else {
    Write-Host "[1/6] Reusing existing Chromium src at $SrcDir" -ForegroundColor Green
}

# 2. Apply JiePower-Chromium C++ stealth core + strict hooks
Write-Host "[2/6] Injecting JiePower-Chromium C++20 stealth core & applying all patches (--strict)..." -ForegroundColor Yellow
& $PyCmd (Join-Path $PSScriptRoot "apply_patches.py") --src $SrcDir --strict
if ($LASTEXITCODE -ne 0) { throw "apply_patches.py --strict failed with exit code $LASTEXITCODE" }

# 3. Generate optimized official Release args.gn
# Open-source builds default to royalty-free Chromium codecs (`proprietary_codecs = false`,
# `ffmpeg_branding = "Chromium"`). Pass `-EnableProprietaryCodecs` only if you hold the required
# H.264/AAC patent licenses and comply with FFmpeg LGPL redistribution obligations.
$PropCodecs = if ($EnableProprietaryCodecs) { "true" } else { "false" }
$FfmpegBrand = if ($EnableProprietaryCodecs) { "Chrome" } else { "Chromium" }
Write-Host "[3/6] Generating Release args.gn (proprietary_codecs=$PropCodecs, ffmpeg_branding=$FfmpegBrand)..." -ForegroundColor Yellow
$OutBuild = Join-Path $SrcDir "out\JiePowerRelease"
New-Item -ItemType Directory -Force -Path $OutBuild | Out-Null
$ArgsGn = @"
is_debug = false
is_official_build = true
is_component_build = false
symbol_level = 0
blink_symbol_level = 0
v8_symbol_level = 0
enable_nacl = false
proprietary_codecs = $PropCodecs
ffmpeg_branding = "$FfmpegBrand"
google_api_key = ""
google_default_client_id = ""
google_default_client_secret = ""
use_official_google_api_keys = false
chrome_pgo_phase = 0
target_cpu = "x64"
"@
[System.IO.File]::WriteAllText((Join-Path $OutBuild "args.gn"), $ArgsGn, [System.Text.UTF8Encoding]::new($false))

Push-Location $SrcDir
try {
    Write-Host "[4/6] Running gn gen out/JiePowerRelease..." -ForegroundColor Yellow
    gn gen out/JiePowerRelease
    if ($LASTEXITCODE -ne 0) { throw "gn gen failed" }

    Write-Host "[5/6] Compiling JiePower-Chromium (autoninja -C out/JiePowerRelease chrome)..." -ForegroundColor Yellow
    autoninja -C out/JiePowerRelease chrome
    if ($LASTEXITCODE -ne 0) { throw "autoninja compile failed" }
} finally {
    Pop-Location
}

# 6. Package portable kernel directory + ZIP + SHA256SUMS.txt + jiepower-kernel-manifest.json
Write-Host "[6/6] Packaging portable JiePower-Chromium bundle to $OutputDir..." -ForegroundColor Yellow
$StageDir = Join-Path $OutputDir "JiePower-Chromium-$ChromiumTag-win64"
if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

Copy-Item -Force (Join-Path $OutBuild "chrome.exe") (Join-Path $StageDir "jiepower-chrome.exe")
foreach ($pattern in @("*.dll", "*.pak", "*.bin", "icudtl.dat", "v8_context_snapshot.bin", "vk_swiftshader_icd.json", "*.manifest")) {
    Get-ChildItem -Path $OutBuild -Filter $pattern -ErrorAction SilentlyContinue | Copy-Item -Destination $StageDir -Force
}
if (Test-Path (Join-Path $OutBuild "locales")) {
    Copy-Item -Recurse -Force (Join-Path $OutBuild "locales") (Join-Path $StageDir "locales")
}

$ZipName = "JiePower-Chromium-$ChromiumTag-win64.zip"
$ZipPath = Join-Path $OutputDir $ZipName
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $ZipPath -CompressionLevel Optimal

$Hash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$ZipBytes = (Get-Item -LiteralPath $ZipPath).Length
$SumLine = "$Hash  $ZipName"
[System.IO.File]::WriteAllText((Join-Path $OutputDir "SHA256SUMS.txt"), "$SumLine`n", [System.Text.UTF8Encoding]::new($false))

$Manifest = @{
    name = "JiePower-Chromium"
    kind = "jiepower-chromium"
    version = $ChromiumTag
    executable = "jiepower-chrome.exe"
    archive = $ZipName
    sha256 = $Hash
    sizeBytes = $ZipBytes
    builtAt = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    pillars = @(
        "zero-argv-config",
        "edge-aware-canvas-zero-solid-distortion",
        "native-webrtc-replace-sdp",
        "native-http-ws-port-scan-shield"
    )
} | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText((Join-Path $OutputDir "jiepower-kernel-manifest.json"), "$Manifest`n", [System.Text.UTF8Encoding]::new($false))

Write-Host "Build complete!" -ForegroundColor Green
Write-Host "  Portable EXE : $StageDir\jiepower-chrome.exe"
Write-Host "  Release ZIP  : $ZipPath ($ZipBytes bytes)"
Write-Host "  SHA-256      : $Hash"
Write-Host "Import directly inside JiePower Browser -> 内核管理 -> 导入自研 JiePower-Chromium ZIP" -ForegroundColor Cyan
