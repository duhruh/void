#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_DIR="$REPO_ROOT/core"
JNI_OUT="$REPO_ROOT/android/core-hardware/src/main/jniLibs"
KT_OUT="$REPO_ROOT/android/core-hardware/src/main/java"

cd "$CORE_DIR"

TARGETS="${VOID_ANDROID_TARGETS:-arm64-v8a armeabi-v7a x86_64}"
PROFILE="${VOID_CARGO_PROFILE:-release}"
PROFILE_ARGS=(--release)
if [[ "$PROFILE" != "release" ]]; then
  PROFILE_ARGS=(--profile "$PROFILE")
fi

ARGS=()
FIRST_TARGET=""
for t in $TARGETS; do
  if [[ -z "$FIRST_TARGET" ]]; then
    FIRST_TARGET="$t"
  fi
  ARGS+=(-t "$t")
done

if [[ -z "$FIRST_TARGET" ]]; then
  echo "No Android targets specified in VOID_ANDROID_TARGETS." >&2
  exit 1
fi

cargo ndk "${ARGS[@]}" -o "$JNI_OUT" build "${PROFILE_ARGS[@]}" --lib

BINDGEN_LIB="$JNI_OUT/${FIRST_TARGET}/libvoid_core.so"
if [[ ! -f "$BINDGEN_LIB" ]]; then
  echo "Expected compiled library for uniffi-bindgen not found: $BINDGEN_LIB" >&2
  exit 1
fi

cargo run -p uniffi-bindgen --bin uniffi-bindgen -- generate --library "$BINDGEN_LIB" --language kotlin --out-dir "$KT_OUT"
