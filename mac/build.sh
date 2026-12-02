#!/bin/bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
output="${1:-$root/dist}"
mkdir -p "$output"
output="$(cd "$output" && pwd)"
app="$output/FTP Sürücü.app"
if [[ -e "$app" ]]; then
    printf 'Çıktı zaten mevcut: %s\n' "$app" >&2
    exit 1
fi

stage="$(mktemp -d "$output/.ftpsurucu-build.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
bundle="$stage/FTP Sürücü.app"
mkdir -p "$bundle/Contents/MacOS" "$bundle/Contents/Resources/ftpsurucu"
cp "$root/mac/Info.plist" "$bundle/Contents/Info.plist"
cp "$root/LICENSE" "$bundle/Contents/Resources/LICENSE"
cp "$root/ftpsurucu/"*.py "$bundle/Contents/Resources/ftpsurucu/"

sdk="$(xcrun --sdk macosx --show-sdk-path)"
for arch in arm64 x86_64; do
    xcrun swiftc -O -parse-as-library -sdk "$sdk" -target "$arch-apple-macosx14.0" \
        "$root/mac/App.swift" -o "$stage/FtpSurucu-$arch"
    xcrun swiftc -O -suppress-warnings -sdk "$sdk" -target "$arch-apple-macosx14.0" \
        "$root/mac/Keychain.swift" -o "$stage/FtpSurucuKeychain-$arch"
done
for binary in FtpSurucu FtpSurucuKeychain; do
    xcrun lipo -create "$stage/$binary-arm64" "$stage/$binary-x86_64" -output "$bundle/Contents/MacOS/$binary"
    architectures="$(xcrun lipo -archs "$bundle/Contents/MacOS/$binary")"
    if [[ "$architectures" != "x86_64 arm64" && "$architectures" != "arm64 x86_64" ]]; then
        printf 'Beklenmeyen mimariler (%s): %s\n' "$binary" "$architectures" >&2
        exit 1
    fi
done

xcrun swift "$root/mac/make-icon.swift" "$stage/AppIcon.iconset"
iconutil -c icns "$stage/AppIcon.iconset" -o "$bundle/Contents/Resources/AppIcon.icns"
identity="${FTPSURUCU_SIGN_IDENTITY:--}"
sign_args=(--force --sign "$identity")
if [[ "$identity" != "-" ]]; then
    sign_args+=(--options runtime --timestamp)
fi
codesign "${sign_args[@]}" --identifier com.ftpsurucu.keychain "$bundle/Contents/MacOS/FtpSurucuKeychain"
codesign "${sign_args[@]}" "$bundle"
codesign --verify --deep --strict "$bundle"
mv "$bundle" "$app"
printf '%s\n' "$app"
