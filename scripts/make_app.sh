#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build build/PackRat.app (Apple Silicon + Intel)  [--install: copy to /Applications and register that;
#  --register: register the build/ copy instead (development)]: the Swift app, the Rust engine (`packrat`) and the
# Finder menu extension. Command Line Tools only (no Xcode); ad-hoc signed (no paid Apple account).
# EXPERIMENTAL — use at your own risk; keep backups.
set -euo pipefail
P="$(cd "$(dirname "$0")/.." && pwd)"
cd "$P"
. "${HOME}/Claude_Code/tools/env.sh" 2>/dev/null || true
export RUSTFLAGS="--remap-path-prefix=$P=. --remap-path-prefix=$HOME=~"
export MACOSX_DEPLOYMENT_TARGET=11.0
VER=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
cargo build --release -p packrat-cli -p packrat-unrar --target aarch64-apple-darwin
cargo build --release -p packrat-cli -p packrat-unrar --target x86_64-apple-darwin
APP="$P/build/PackRat.app"; EXT="$APP/Contents/PlugIns/PackRatFinder.appex"
rm -rf "$APP"; mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$EXT/Contents/MacOS" "$P/build/obj"
# "packrat-engine", not "packrat": Mac disks ignore case, so "packrat" and "PackRat" would be one file
lipo -create target/aarch64-apple-darwin/release/packrat target/x86_64-apple-darwin/release/packrat -output "$APP/Contents/MacOS/packrat-engine"
# the separate RAR helper (unRAR licence, extract only) with its licence text
lipo -create target/aarch64-apple-darwin/release/packrat-unrar target/x86_64-apple-darwin/release/packrat-unrar -output "$APP/Contents/MacOS/packrat-unrar"
for arch in arm64 x86_64; do
  swiftc -O -target $arch-apple-macos11.0 -o "$P/build/obj/PackRat-$arch" app/Sources/*.swift
  swiftc -O -target $arch-apple-macos11.0 -module-name PackRatFinder -parse-as-library -application-extension \
    -framework FinderSync -Xlinker -e -Xlinker _NSExtensionMain -o "$P/build/obj/PackRatFinder-$arch" app/Finder/FinderSync.swift
done
lipo -create "$P/build/obj/PackRat-arm64" "$P/build/obj/PackRat-x86_64" -output "$APP/Contents/MacOS/PackRat"
lipo -create "$P/build/obj/PackRatFinder-arm64" "$P/build/obj/PackRatFinder-x86_64" -output "$EXT/Contents/MacOS/PackRatFinder"
sed "s/@VERSION@/$VER/g" app/Info.plist > "$APP/Contents/Info.plist"
sed "s/@VERSION@/$VER/g" app/Finder/Info.plist > "$EXT/Contents/Info.plist"
# app icon (our own artwork: tools/make_icon.swift -> assets/icon_1024.png)
SET="$P/build/AppIcon.iconset"; rm -rf "$SET"; mkdir -p "$SET"
for sz in 16 32 128 256 512; do
  sips -z $sz $sz assets/icon_1024.png --out "$SET/icon_${sz}x${sz}.png" >/dev/null
  sips -z $((sz*2)) $((sz*2)) assets/icon_1024.png --out "$SET/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "$SET" -o "$APP/Contents/Resources/AppIcon.icns"
cp LICENSE "$APP/Contents/Resources/"
cp crates/unrar-helper/UNRAR-LICENSE.txt "$APP/Contents/Resources/"
codesign -f -s - --entitlements app/Finder/FinderSync.entitlements "$EXT"
codesign -f -s - "$APP/Contents/MacOS/packrat-engine" "$APP/Contents/MacOS/packrat-unrar"
codesign -f -s - "$APP"
# no local paths inside the programs
for b in "$APP/Contents/MacOS/"* "$EXT/Contents/MacOS/PackRatFinder"; do
  if strings -a "$b" | grep -q "$HOME"; then echo "ERROR: $b contains a local path"; exit 1; fi
done
echo "built: $APP"
LSR=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
# --install: copy to /Applications and make that copy the one macOS uses
if [ "${1:-}" = "--install" ]; then
  pkill -f "PackRat.app/Contents/MacOS/PackRat" || true
  pluginkit -r "$EXT" 2>/dev/null || true
  $LSR -u "$APP" 2>/dev/null || true
  rm -rf /Applications/PackRat.app
  ditto "$APP" /Applications/PackRat.app
  $LSR -f /Applications/PackRat.app
  pluginkit -a /Applications/PackRat.app/Contents/PlugIns/PackRatFinder.appex
  pluginkit -e use -i org.packrat.PackRat.FinderSync
  pkill -f PackRatFinder.appex || true   # Finder restarts the menu extension from the new place
  echo "installed: /Applications/PackRat.app (links, Open With and the Finder menu use it)"
fi
# A copy in build/ must not appear under "Open With" next to the installed one (it gets registered as
# soon as Finder sees it): unregister it, unless --register asks for exactly that.
if [ "${1:-}" != "--register" ]; then
  /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -u "$APP" 2>/dev/null || true
fi
# --register: make this build (in build/) the one macOS uses (packrat:// links, Open With, Finder menu)
if [ "${1:-}" = "--register" ]; then
  /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APP"
  pluginkit -a "$EXT"
  pluginkit -e use -i org.packrat.PackRat.FinderSync
  echo "registered: packrat:// links, Open With and the Finder menu now use this build"
fi
