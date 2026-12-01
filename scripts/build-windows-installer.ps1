# Build the Windows desktop installer locally, the same way
# .github/workflows/release-desktop.yml does (unsigned), with the Belay Router
# the belay-1 model and the OCR models images are read with: one installer
# with everything in it.
#
#   powershell -ExecutionPolicy Bypass -File scripts\build-windows-installer.ps1
#       [-RouterDir <belay-router folder>]
#       [-ModelDir <folder holding manifest.json, model.onnx, ...>]
#       [-OrtDir <folder holding onnxruntime.dll, DirectML.dll, ...>]
#       [-OcrDir <folder holding the three OCR .onnx files>]
#       [-AllowNoModel]   # build the router without belay-1 (rules only)
#       [-NoRouter]       # no router, no model
#
# The Belay Router is its own program, built from the belay-router folder of
# this repository (default; -RouterDir points elsewhere). It builds against
# this repository's daemon crate (its ../daemon). It is installed as
# belay-router.exe next to belay.exe, which forwards `belay router` and
# `belay model` to it.
#
# Model folder default: $env:BELAY_MODELS_DIR\belay-1, else
# %ProgramData%\Belay\models\belay-1 (where `belay model pull` puts it).
# ONNX Runtime default: the folder of $env:ORT_DYLIB_PATH, else the model folder.
# OCR models default: the `belay-ocr` folder next to the model folder
# (scripts\fetch-ocr-models.py downloads them). Without them the installer is
# still built, but its router cannot inspect images and does not send them.
#
# The installer contains whatever model is in that folder. Release installers
# are built by .github/workflows/release-desktop.yml with the public belay-1
# release pinned in the router (0.2.0-rc1, Apache-2.0); a local build with any
# other model (e.g. the private 0.1.0-rc1) must not be published, and the
# script says so at the end. The model is staged into a git-ignored folder for
# the build and removed afterwards; it is never added to tauri.conf.json.
#
# Output: dist\Belay_<version>_x64-setup.exe and its .sha256.
param(
    [string]$RouterDir = "",
    [string]$ModelDir = "",
    [string]$OrtDir = "",
    [string]$OcrDir = "",
    [switch]$AllowNoModel,
    [switch]$NoRouter
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Run($exe, [string[]]$argv) {
    & $exe @argv
    if ($LASTEXITCODE -ne 0) { throw "$exe $($argv -join ' ') failed ($LASTEXITCODE)" }
}

# ---- what goes in ----------------------------------------------------------
$modelFiles = @('manifest.json', 'model.onnx', 'labels.json', 'calibration.json', 'tokenizer.json', 'tokenizer_config.json')
$ortFiles = @('onnxruntime.dll', 'onnxruntime_providers_shared.dll', 'DirectML.dll')
$ocrFiles = @('ch_PP-OCRv3_det_infer.onnx', 'ch_ppocr_mobile_v2.0_cls_infer.onnx', 'ch_PP-OCRv3_rec_infer.onnx')
$bundleModel = $false
$bundleOcr = $false
if (-not $NoRouter) {
    if (-not $RouterDir) { $RouterDir = Join-Path $root 'belay-router' }
    if (-not (Test-Path (Join-Path $RouterDir 'Cargo.toml'))) {
        throw "belay-router not found at $RouterDir. Pass -RouterDir, or -NoRouter for an installer without the router."
    }
    $RouterDir = (Resolve-Path $RouterDir).Path
    if (-not $ModelDir) {
        $ModelDir = if ($env:BELAY_MODELS_DIR) { Join-Path $env:BELAY_MODELS_DIR 'belay-1' } else { Join-Path $env:ProgramData 'Belay\models\belay-1' }
    }
    if (-not $OrtDir) {
        $OrtDir = if ($env:ORT_DYLIB_PATH) { Split-Path -Parent $env:ORT_DYLIB_PATH } else { $ModelDir }
    }
    $missing = @($modelFiles | Where-Object { -not (Test-Path (Join-Path $ModelDir $_)) }) +
               @($ortFiles | Where-Object { -not (Test-Path (Join-Path $OrtDir $_)) })
    if ($missing.Count -eq 0) {
        $bundleModel = $true
    } elseif ($AllowNoModel) {
        Write-Warning "belay-1 not bundled (missing: $($missing -join ', ')); the router will run rules only."
    } else {
        throw "belay-1 / ONNX Runtime files missing: $($missing -join ', ') (model: $ModelDir, runtime: $OrtDir). Pass -ModelDir/-OrtDir, or -AllowNoModel for a rules-only router."
    }
    # The OCR models run on the ONNX Runtime staged with belay-1, so they go in only with it.
    if (-not $OcrDir) { $OcrDir = Join-Path (Split-Path -Parent $ModelDir) 'belay-ocr' }
    $missingOcr = @($ocrFiles | Where-Object { -not (Test-Path (Join-Path $OcrDir $_)) })
    if ($bundleModel -and $missingOcr.Count -eq 0) {
        $bundleOcr = $true
    } else {
        Write-Warning "OCR models not bundled (looked in $OcrDir): the installed router cannot inspect images and will not send them. Run scripts\fetch-ocr-models.py, or pass -OcrDir."
    }
}

Write-Host '== 1/6 frontend (web/dist)' -ForegroundColor Cyan
if (-not (Test-Path web\dist\index.html)) {
    Push-Location web; Run npm @('ci', '--no-audit', '--no-fund'); Run npm @('run', 'build'); Pop-Location
} else { Write-Host '   web/dist exists, reusing it' }

$features = 'channels,ai,netenrich'
Write-Host "== 2/6 belay sidecar (release, features $features)" -ForegroundColor Cyan
Run cargo @('build', '--release', '--bin', 'belay', '--features', $features)
$triple = ((rustc -vV) | Select-String '^host: ').ToString().Substring(6).Trim()
New-Item -ItemType Directory -Force desktop\src-tauri\binaries | Out-Null
Copy-Item target\release\belay.exe "desktop\src-tauri\binaries\belay-$triple.exe" -Force
& "desktop\src-tauri\binaries\belay-$triple.exe" --version

# ---- stage belay-router, belay-1 + ONNX Runtime (git-ignored, removed after the build) ----
# Installed layout: belay-router.exe next to belay.exe;
# <install dir>\models\belay-1\{model files, ONNX Runtime DLLs}, which the
# router finds next to its program when no pulled model exists; plus
# DirectML.dll next to the programs: Windows resolves onnxruntime.dll's own
# dependencies from the program's folder, not the DLL's, and would otherwise
# load the older DirectML.dll from System32.
$stage = 'desktop\src-tauri\models-staging'
$resources = [ordered]@{}
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
if (-not $NoRouter) {
    Write-Host "== 3/6 belay-router from $RouterDir (release)" -ForegroundColor Cyan
    Run cargo @('build', '--release', '--manifest-path', (Join-Path $RouterDir 'Cargo.toml'), '--bin', 'belay-router')
    New-Item -ItemType Directory -Force $stage | Out-Null
    Copy-Item (Join-Path $RouterDir 'target\release\belay-router.exe') "$stage\belay-router.exe"
    & "$stage\belay-router.exe" --version
    $resources['models-staging/belay-router.exe'] = 'belay-router.exe'
} else {
    Write-Host '== 3/6 no router' -ForegroundColor Cyan
}
if ($bundleModel) {
    Write-Host "== 4/6 stage belay-1 from $ModelDir (runtime from $OrtDir)" -ForegroundColor Cyan
    New-Item -ItemType Directory -Force "$stage\belay-1" | Out-Null
    foreach ($f in $modelFiles) { Copy-Item (Join-Path $ModelDir $f) "$stage\belay-1\$f" }
    foreach ($f in $ortFiles) { Copy-Item (Join-Path $OrtDir $f) "$stage\belay-1\$f" }
    foreach ($f in $modelFiles + $ortFiles) { $resources["models-staging/belay-1/$f"] = "models/belay-1/$f" }
    Copy-Item (Join-Path $OrtDir 'DirectML.dll') "$stage\DirectML.dll"
    $resources['models-staging/DirectML.dll'] = 'DirectML.dll'
} else {
    Write-Host '== 4/6 no model to stage' -ForegroundColor Cyan
}
if ($bundleOcr) {
    Write-Host "   OCR models from $OcrDir"
    New-Item -ItemType Directory -Force "$stage\belay-ocr" | Out-Null
    foreach ($f in $ocrFiles) {
        Copy-Item (Join-Path $OcrDir $f) "$stage\belay-ocr\$f"
        $resources["models-staging/belay-ocr/$f"] = "models/belay-ocr/$f"
    }
    $notice = Join-Path $OcrDir 'belay-ocr-NOTICE.txt'
    if (Test-Path $notice) {
        Copy-Item $notice "$stage\belay-ocr-NOTICE.txt"
        $resources['models-staging/belay-ocr-NOTICE.txt'] = 'LICENSES/belay-ocr-NOTICE.txt'
    }
}

Write-Host '== 5/6 NSIS installer' -ForegroundColor Cyan
$override = Join-Path $env:TEMP 'belay-ci-override.json'
$cfg = @{ build = @{ beforeBuildCommand = '' }; bundle = @{ createUpdaterArtifacts = $false } }
if ($resources.Count) { $cfg.bundle.resources = $resources }
$cfg | ConvertTo-Json -Depth 5 | Out-File -Encoding ascii $override
try {
    Push-Location desktop\src-tauri
    Run cargo @('tauri', 'build', '--bundles', 'nsis', '--config', $override)
} finally {
    Pop-Location
    git checkout -- desktop/src-tauri/Cargo.toml 2>$null
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
}

Write-Host '== 6/6 stage + checksum' -ForegroundColor Cyan
$version = (Get-Content desktop\src-tauri\tauri.conf.json -Raw | ConvertFrom-Json).version
$name = "Belay_${version}_x64-setup.exe"
New-Item -ItemType Directory -Force dist | Out-Null
Copy-Item "desktop\src-tauri\target\release\bundle\nsis\$name" dist\ -Force
$hash = (Get-FileHash "dist\$name" -Algorithm SHA256).Hash.ToLower()
"$hash *$name" | Out-File -Encoding ascii "dist\$name.sha256"
Write-Host ""
Write-Host "Built dist\$name" -ForegroundColor Green
Write-Host "SHA256 $hash"
if ($bundleModel) {
    # The public release: belay-1 0.2.0-rc1 (SECBLOK/belay_model, Apache-2.0).
    $publicManifest = 'fe553020652513941fcfeb85abe066bfca25dda0c9bf58cf76d161134ac8d02c'
    $manifest = (Get-FileHash (Join-Path $ModelDir 'manifest.json') -Algorithm SHA256).Hash.ToLower()
    if ($manifest -eq $publicManifest) {
        Write-Host 'Contains belay-1 0.2.0-rc1 (public, Apache-2.0).'
    } else {
        Write-Host "Contains a belay-1 bundle that is not the public release (manifest $($manifest.Substring(0, 16))...): do not publish this installer." -ForegroundColor Yellow
    }
}
if ($bundleOcr) { Write-Host 'Contains the OCR models (images are read and inspected).' }
elseif (-not $NoRouter) { Write-Host 'No OCR models: the installed router does not send images.' -ForegroundColor Yellow }
