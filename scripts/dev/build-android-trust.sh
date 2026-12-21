#!/usr/bin/env bash
# Build the same locked native crate for every ABI distributed by JNA.
set -euo pipefail
cd "$(dirname "$0")/../../interop/e2ee"
export CARGO_TARGET_DIR="$PWD/target"
bin="${ANDROID_HOME:?Android SDK required}/ndk/28.2.13676358/toolchains/llvm/prebuilt/linux-x86_64/bin"
out="${1:-$PWD/../../android/app/build/generated/trust-jni}"
build() {
    local target=$1 abi=$2 clang=$3 prefix=${1//-/_}
    local cc="$bin/${clang}26-clang"
    test -x "$cc" || { echo "Install NDK 28.2.13676358 for Linux" >&2; exit 1; }
    env "CC_$prefix=$cc" "AR_$prefix=$bin/llvm-ar" "CARGO_TARGET_${prefix^^}_LINKER=$cc" \
        cargo build --locked --release --lib --target "$target"
    install -Dm644 "target/$target/release/libvault_e2ee.so" "$out/$abi/libvault_e2ee.so"
}
build aarch64-linux-android arm64-v8a aarch64-linux-android
build x86_64-linux-android x86_64 x86_64-linux-android
build armv7-linux-androideabi armeabi-v7a armv7a-linux-androideabi
build i686-linux-android x86 i686-linux-android
