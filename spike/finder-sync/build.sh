#!/bin/bash
# Spike build: PackRat.app with a Finder Sync extension, using only the Command Line Tools.
set -euo pipefail
cd "$(dirname "$0")"
APP="$PWD/build/PackRat.app"; EXT="$APP/Contents/PlugIns/PackRatFinder.appex"
rm -rf build; mkdir -p "$APP/Contents/MacOS" "$EXT/Contents/MacOS"
swiftc -O -o "$APP/Contents/MacOS/PackRat" App.swift
swiftc -O -module-name PackRatFinder -parse-as-library -application-extension \
  -framework FinderSync -Xlinker -e -Xlinker _NSExtensionMain -o "$EXT/Contents/MacOS/PackRatFinder" FinderSync.swift
cat > "$APP/Contents/Info.plist" <<'PL'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.packrat.PackRat</string>
<key>CFBundleName</key><string>PackRat</string>
<key>CFBundleExecutable</key><string>PackRat</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.0.1</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSMinimumSystemVersion</key><string>11.0</string>
<key>LSUIElement</key><true/>
<key>CFBundleURLTypes</key><array><dict>
  <key>CFBundleURLName</key><string>org.packrat.PackRat</string>
  <key>CFBundleURLSchemes</key><array><string>packrat</string></array>
</dict></array>
</dict></plist>
PL
cat > "$EXT/Contents/Info.plist" <<'PL'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.packrat.PackRat.FinderSync</string>
<key>CFBundleName</key><string>PackRat Finder Menu</string>
<key>CFBundleDisplayName</key><string>PackRat Finder Menu</string>
<key>CFBundleExecutable</key><string>PackRatFinder</string>
<key>CFBundlePackageType</key><string>XPC!</string>
<key>CFBundleShortVersionString</key><string>0.0.1</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSMinimumSystemVersion</key><string>11.0</string>
<key>NSExtension</key><dict>
  <key>NSExtensionPointIdentifier</key><string>com.apple.FinderSync</string>
  <key>NSExtensionPrincipalClass</key><string>FinderSync</string>
</dict>
</dict></plist>
PL
cat > build/ext.entitlements <<'PL'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>
PL
codesign -f -s - --entitlements build/ext.entitlements "$EXT"
codesign -f -s - "$APP"
codesign -dv "$EXT" 2>&1 | grep -E 'Identifier|Signature'
echo "built $APP"
