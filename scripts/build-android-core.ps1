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

Push-Location $coreDir
try {
    cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o $jniOut build --release --lib
    cargo build --release --lib
    cargo run -p uniffi-bindgen --bin uniffi-bindgen -- generate --library "target\release\void_core.dll" --language kotlin --out-dir $ktOut
} finally {
    Pop-Location
}
