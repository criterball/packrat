# PackRat
A free, open-source archiver for macOS that works like 7-Zip on Windows: right-click files in Finder
to extract or compress them. Written in Rust (engine) and Swift (Finder menu and windows).

**EXPERIMENTAL — early development. Use at your own risk; keep backups.**

Licence: GNU GPL v3 or later. RAR archives can be extracted but never created.

## What it does
- **Finder right-click menu** (PackRat ▸ Open Archive, Extract Files…, Extract Here, Extract to "name/",
  Test Archive, Add to Archive…, Add to "name.7z" / "name.zip") and Services entries.
- **Opens** ZIP, 7z, RAR (extract only, through a separate unRAR helper), tar, tar.gz/.bz2/.xz/.zst,
  single .gz/.bz2/.xz/.zst files, and **split archives** (`name.7z.001`, `.002`, …; any piece will do).
- **Creates** ZIP (optional AES-256 password), 7z (solid, AES-256, optionally hidden names) and the tar kinds,
  optionally **cut into pieces** of a chosen size (e.g. `4092M` for FAT32 sticks).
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
