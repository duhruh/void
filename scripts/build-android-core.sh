#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_DIR="$REPO_ROOT/core"
JNI_OUT="$REPO_ROOT/android/core-hardware/src/main/jniLibs"
KT_OUT="$REPO_ROOT/android/core-hardware/src/main/java"

cd "$CORE_DIR"

TARGETS="${VOID_ANDROID_TARGETS:-arm64-v8a armeabi-v7a x86_64}"
ARGS=()
for t in $TARGETS; do
  ARGS+=(-t "$t")
done

cargo ndk "${ARGS[@]}" -o "$JNI_OUT" build --release --lib
cargo build --release --lib

if [[ -f "target/release/libvoid_core.so" ]]; then
  HOST_LIB="target/release/libvoid_core.so"
elif [[ -f "target/release/libvoid_core.dylib" ]]; then
  HOST_LIB="target/release/libvoid_core.dylib"
else
  HOST_LIB="target/release/void_core.dll"
fi

cargo run -p uniffi-bindgen --bin uniffi-bindgen -- generate --library "$HOST_LIB" --language kotlin --out-dir "$KT_OUT"
