#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Build build/PackRat-<version>.dmg: PackRat.app + an Applications shortcut (drag to install), a
# READ ME and the licences, laid out in a Finder window. Needs build/PackRat.app (scripts/make_app.sh).
# EXPERIMENTAL — use at your own risk; keep backups.
set -euo pipefail
P="$(cd "$(dirname "$0")/.." && pwd)"
cd "$P"
APP="$P/build/PackRat.app"
[ -d "$APP" ] || { echo "build/PackRat.app missing: run scripts/make_app.sh first"; exit 1; }
VER=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
OUT="$P/build/PackRat-$VER.dmg"
ST="$P/build/dmg-staging"; RW="$P/build/dmg-rw.dmg"
rm -rf "$ST" "$RW"; mkdir -p "$ST/Licences"
ditto "$APP" "$ST/PackRat.app"
ln -s /Applications "$ST/Applications"
cp LICENSE "$ST/Licences/GPL-3.0 (PackRat).txt"
cp crates/unrar-helper/UNRAR-LICENSE.txt "$ST/Licences/unRAR (RAR extraction helper).txt"
cat > "$ST/READ ME.txt" <<TXT
PackRat $VER — a free archiver for macOS that works like 7-Zip on Windows.

EXPERIMENTAL — it is new software: keep backups of anything important. Use at your own risk.

INSTALL
1. Drag PackRat onto the Applications folder in this window.
2. Open PackRat from Applications. The first time, macOS may say it "cannot verify" the app
   (PackRat is free software without a paid Apple developer certificate). Then:
   right-click PackRat in Applications > Open > Open,
   or System Settings > Privacy & Security > "Open Anyway".
3. In PackRat's window, click "Turn on" next to "Finder right-click menu" (or switch on
   "PackRat Finder Menu" in System Settings > General > Login Items & Extensions > Finder).

UPDATING
Drag the new PackRat onto Applications (Replace), then OPEN IT ONCE. The right-click menu
only comes back after the new version has been opened. Services may need a log out and in.

USE
Right-click files in Finder > PackRat: Open Archive, Extract Here, Extract to "name/",
Add to Archive…, Add to "name.zip" (your default format: change it in PackRat's Settings).
Opens ZIP, 7z, RAR, tar (.gz .bz2 .xz .zst .lz4 .lz .br .lzma .Z), single compressed files, comic
archives, .jar/.apk/.epub, .deb/.rpm/.cpio, .cab, LHA, self-extracting .exe, disk images (.dmg, .iso),
installer packages (.pkg), and split archives (name.7z.001, .002, …: open any piece). Add to Archive… can cut a new archive into pieces, and adds
files to an archive that already exists. Checksums (CRC/SHA) can be switched on in Settings.
More: PackRat > Help.
Creates ZIP, 7z and tar kinds. RAR archives are extracted only, never created.
Help: PackRat > Help > PackRat Help. Settings (themes, text size): PackRat > Settings…

UNINSTALL
Drag PackRat from Applications to the Bin.

LICENCES
PackRat: GNU GPL version 3 or later (Licences folder). RAR extraction uses the unRAR source code
by Alexander Roshal in a separate helper program (its own code MIT), under the unRAR licence (Licences folder).
TXT
# read/write image first, to lay out the window
SIZE_MB=$(( $(du -sm "$ST" | cut -f1) + 20 ))
hdiutil create -srcfolder "$ST" -volname "PackRat" -fs HFS+ -format UDRW -size ${SIZE_MB}m -ov "$RW" >/dev/null
MNT=$(hdiutil attach -readwrite -noverify -noautoopen "$RW" | awk -F'\t' '/\/Volumes\// {print $NF; exit}')
[ -n "$MNT" ] || { echo "could not mount the image"; exit 1; }
VOL=$(basename "$MNT")
osascript <<OSA || echo "(window layout skipped: Finder did not answer)"
tell application "Finder"
  tell disk "$VOL"
    open
    set current view of container window to icon view
    set toolbar visible of container window to false
    set statusbar visible of container window to false
    set bounds of container window to {200, 120, 780, 520}
    set vo to the icon view options of container window
    set arrangement of vo to not arranged
    set icon size of vo to 112
    set text size of vo to 13
    set position of item "PackRat.app" of container window to {150, 150}
    set position of item "Applications" of container window to {430, 150}
    set position of item "READ ME.txt" of container window to {150, 300}
    set position of item "Licences" of container window to {430, 300}
    update without registering applications
    delay 1
    close
  end tell
end tell
OSA
# the disk's own icon (after the Finder step, which otherwise drops it)
cp "$APP/Contents/Resources/AppIcon.icns" "$MNT/.VolumeIcon.icns"
SetFile -a C "$MNT"
rm -rf "$MNT/.fseventsd" "$MNT/.Trashes"
echo "layout: $(ls -A "$MNT" | tr '\n' ' ')"
# not an "Open With" entry once the image is gone
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -u "$MNT/PackRat.app" 2>/dev/null || true
sync
hdiutil detach "$MNT" >/dev/null || hdiutil detach -force "$MNT" >/dev/null
rm -f "$OUT"
hdiutil convert "$RW" -format UDZO -imagekey zlib-level=9 -o "$OUT" >/dev/null
rm -f "$RW"; rm -rf "$ST"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -u "$APP" 2>/dev/null || true
hdiutil verify "$OUT" >/dev/null && echo "built: $OUT ($(du -h "$OUT" | cut -f1))"
