$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$coreDir = Join-Path $repoRoot "core"
$jniOut = Join-Path $repoRoot "android\core-hardware\src\main\jniLibs"
$ktOut = Join-Path $repoRoot "android\core-hardware\src\main\java"

if (-not $env:ANDROID_NDK_HOME) {
    $defaultNdk = Join-Path $env:LOCALAPPDATA "Android\Sdk\ndk\27.2.12479018"
    if (Test-Path $defaultNdk) {
        $env:ANDROID_NDK_HOME = $defaultNdk
    }
}
if (-not $env:ANDROID_NDK_HOME -or -not (Test-Path $env:ANDROID_NDK_HOME)) {
    throw "ANDROID_NDK_HOME is not set or does not exist."
}

$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

$targets = if ($env:VOID_ANDROID_TARGETS) {
    $env:VOID_ANDROID_TARGETS -split '\s+' | Where-Object { $_ }
} else {
    @("arm64-v8a", "armeabi-v7a", "x86_64")
}
if (-not $targets -or $targets.Count -eq 0) {
    throw "No Android targets specified in VOID_ANDROID_TARGETS."
}

$profile = if ($env:VOID_CARGO_PROFILE) { $env:VOID_CARGO_PROFILE } else { "release" }
$profileArgs = if ($profile -eq "release") { @("--release") } else { @("--profile", $profile) }
$targetArgs = @()
foreach ($t in $targets) {
    $targetArgs += @("-t", $t)
}

Push-Location $coreDir
try {
    & cargo ndk @targetArgs -o $jniOut build @profileArgs --lib
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $bindgenLib = Join-Path $jniOut "$($targets[0])\libvoid_core.so"
    if (-not (Test-Path $bindgenLib)) {
        throw "Expected compiled library for uniffi-bindgen not found: $bindgenLib"
    }

    & cargo run -p uniffi-bindgen --bin uniffi-bindgen -- generate --library $bindgenLib --language kotlin --out-dir $ktOut
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}
