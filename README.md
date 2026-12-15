# PackRat
A free, open-source archiver for macOS that works like 7-Zip on Windows: right-click files in Finder
to extract or compress them. Written in Rust (engine) and Swift (Finder menu and windows).

**EXPERIMENTAL — early development. Use at your own risk; keep backups.**

**No warranty** of any kind (see the GPL licence).

Licence: GNU GPL v3 or later. RAR archives can be extracted but never created: RAR extraction uses the unRAR
source code by Alexander Roshal (unRAR licence, `crates/unrar-helper/UNRAR-LICENSE.txt`) in a separate helper
program, `packrat-unrar`, whose own code is MIT so that it may be combined with unRAR. PackRat never links it.

## What it does
- **Finder right-click menu**, kept short: PackRat ▸ Open Archive, Extract Here, Extract to "name/",
  Add to Archive…, Add to "name.zip" (the default format, set in Settings). Services entries as a
  fallback while the Finder menu is off.
- **Opens and creates** ZIP (optional AES-256 password; also reads Deflate64, PPMd, XZ and old PKZIP methods),
  7z (solid, AES-256, optionally hidden names; also reads Zstd/Brotli/LZ4/Deflate from the 7-Zip forks),
  tar with gzip, bzip2, xz, zstd, lz4, lzip, Brotli or LZMA, the same as single compressed files, and comic
  book archives (.cbz/.cb7/.cbt); optionally **cut into pieces** (`name.7z.001`, …; any piece opens it).
- **Opens only**: RAR/.cbr (through a separate unRAR helper), .Z/tar.Z, .jar/.apk/.ipa/.xpi/.epub, .deb, .rpm,
  .cpio, .a, .cab, LHA/LZH, self-extracting .exe (7z/ZIP/RAR inside), and through macOS's own tools disk images
  (.dmg, .iso, .cdr, .sparseimage), installer packages (.pkg, payload unpacked) and xar.
- **Adds files to existing archives** (ZIP, 7z, tar kinds): same names are replaced, the rest is kept; the old
  archive is only replaced when the new one is complete.
- **Smart "Extract to name/"**: an archive holding one folder or one file gives you that folder or file, not
  `name/name/` (can be switched off in Settings).
- **Checksums** (off by default; switch on in Settings): CRC-32, CRC-64, SHA-1, SHA-256, SHA-512 from the Finder
  menu, with Copy, Save (shasum format) and a field to compare against a pasted checksum.
- Safe extraction: nothing is written outside the destination; half-written files never appear.
- Archive browser, progress with Cancel, themes (System, Light, Dark, Dark Blue, Matrix) and text size.

## Building
Needs the Rust toolchain and Apple's Command Line Tools (no Xcode).
- `cargo test --release` — engine tests.
- `scripts/make_app.sh` — builds `build/PackRat.app` (universal: Apple Silicon and Intel, ad-hoc signed).
- `scripts/make_dmg.sh` — builds `build/PackRat-<version>.dmg`.

Command line: `packrat-engine` inside the app (`list`, `test`, `extract`, `add`; run it without arguments for help).
