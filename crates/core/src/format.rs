// SPDX-License-Identifier: GPL-3.0-or-later
//! Archive formats and how to recognise them (by content first, then by name).

use crate::{Error, Result};
use std::io::Read;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Zip,
    SevenZ,
    Tar,
    TarGz,
    TarBz2,
    TarXz,
    TarZst,
    TarLz4,
    TarLzma,
    TarLz,
    TarBr,
    /// tar.Z (old Unix compress): extract only.
    TarZ,
    Gz,
    Bz2,
    Xz,
    Zst,
    Lz4,
    /// The old ".lzma" format (LZMA "alone", before xz).
    Lzma,
    /// lzip (.lz).
    Lz,
    /// Brotli (.br).
    Br,
    /// Unix compress (.Z): extract only.
    Z,
    /// Recognised only (extracting needs the separate RAR helper; never created).
    Rar,
    // Extract only (see containers.rs and diskimg.rs):
    Cpio,
    /// Unix ar archives, including Debian packages (.deb).
    Ar,
    Rpm,
    /// Windows cabinet (.cab).
    Cab,
    /// LHA/LZH.
    Lzh,
    /// Disk images macOS can attach (.dmg, .iso, .cdr, .sparseimage).
    DiskImage,
    /// macOS installer packages (.pkg, .mpkg).
    Pkg,
    /// Plain xar archives.
    Xar,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Format::Zip => "ZIP",
            Format::SevenZ => "7z",
            Format::Tar => "tar",
            Format::TarGz => "tar.gz",
            Format::TarBz2 => "tar.bz2",
            Format::TarXz => "tar.xz",
            Format::TarZst => "tar.zst",
            Format::TarLz4 => "tar.lz4",
            Format::TarLzma => "tar.lzma",
            Format::TarLz => "tar.lz",
            Format::TarBr => "tar.br",
            Format::TarZ => "tar.Z",
            Format::Gz => "gzip",
            Format::Bz2 => "bzip2",
            Format::Xz => "xz",
            Format::Zst => "zstd",
            Format::Lz4 => "LZ4",
            Format::Lzma => "LZMA",
            Format::Lz => "lzip",
            Format::Br => "Brotli",
            Format::Z => "compress (.Z)",
            Format::Rar => "RAR",
            Format::Cpio => "cpio",
            Format::Ar => "ar",
            Format::Rpm => "RPM",
            Format::Cab => "CAB",
            Format::Lzh => "LHA",
            Format::DiskImage => "disk image",
            Format::Pkg => "installer package",
            Format::Xar => "xar",
        }
    }

    /// File name extension (without dot) for new archives.
    pub fn extension(self) -> &'static str {
        match self {
            Format::Zip => "zip",
            Format::SevenZ => "7z",
            Format::Tar => "tar",
            Format::TarGz => "tar.gz",
            Format::TarBz2 => "tar.bz2",
            Format::TarXz => "tar.xz",
            Format::TarZst => "tar.zst",
            Format::TarLz4 => "tar.lz4",
            Format::TarLzma => "tar.lzma",
            Format::TarLz => "tar.lz",
            Format::TarBr => "tar.br",
            Format::TarZ => "tar.Z",
            Format::Gz => "gz",
            Format::Bz2 => "bz2",
            Format::Xz => "xz",
            Format::Zst => "zst",
            Format::Lz4 => "lz4",
            Format::Lzma => "lzma",
            Format::Lz => "lz",
            Format::Br => "br",
            Format::Z => "Z",
            Format::Rar => "rar",
            Format::Cpio => "cpio",
            Format::Ar => "ar",
            Format::Rpm => "rpm",
            Format::Cab => "cab",
            Format::Lzh => "lzh",
            Format::DiskImage => "dmg",
            Format::Pkg => "pkg",
            Format::Xar => "xar",
        }
    }

    pub fn is_tar(self) -> bool {
        matches!(
            self,
            Format::Tar | Format::TarGz | Format::TarBz2 | Format::TarXz | Format::TarZst | Format::TarLz4 | Format::TarLzma | Format::TarLz | Format::TarBr | Format::TarZ
        )
    }

    pub fn is_single_stream(self) -> bool {
        matches!(self, Format::Gz | Format::Bz2 | Format::Xz | Format::Zst | Format::Lz4 | Format::Lzma | Format::Lz | Format::Br | Format::Z)
    }

    /// PackRat can write this format (RAR and .Z are extract only).
    pub fn can_create(self) -> bool {
        !matches!(
            self,
            Format::Rar | Format::Z | Format::TarZ | Format::Cpio | Format::Ar | Format::Rpm | Format::Cab | Format::Lzh | Format::DiskImage | Format::Pkg | Format::Xar
        )
    }

    /// Format by name ("zip", "7z", "tar.gz", "tgz", …), for the command line and the app.
    pub fn parse(s: &str) -> Option<Format> {
        if s.trim_start_matches('.') == "Z" {
            return Some(Format::Z);
        }
        if s.trim_start_matches('.') == "tar.Z" || s.trim_start_matches('.') == "taz" {
            return Some(Format::TarZ);
        }
        Some(match s.to_ascii_lowercase().trim_start_matches('.') {
            "zip" | "cbz" => Format::Zip,
            "7z" | "cb7" => Format::SevenZ,
            "tar" | "cbt" => Format::Tar,
            "tar.gz" | "tgz" | "targz" => Format::TarGz,
            "tar.bz2" | "tbz" | "tbz2" | "tarbz2" => Format::TarBz2,
            "tar.xz" | "txz" | "tarxz" => Format::TarXz,
            "tar.zst" | "tzst" | "tarzst" => Format::TarZst,
            "gz" | "gzip" => Format::Gz,
            "bz2" | "bzip2" => Format::Bz2,
            "xz" => Format::Xz,
            "zst" | "zstd" => Format::Zst,
            "tar.lz4" | "tlz4" => Format::TarLz4,
            "tar.lzma" | "tlzma" => Format::TarLzma,
            "tar.lz" | "tlz" => Format::TarLz,
            "tar.br" => Format::TarBr,
            "lz4" => Format::Lz4,
            "lzma" => Format::Lzma,
            "lz" | "lzip" => Format::Lz,
            "br" | "brotli" => Format::Br,
            "rar" => Format::Rar,
            _ => return None,
        })
    }

    /// Strip this format's extension from an archive's file name ("photos.tar.gz" -> "photos").
    pub fn stem(self, file_name: &str) -> String {
        let lower = file_name.to_ascii_lowercase();
        let exts: &[&str] = match self {
            Format::TarGz => &[".tar.gz", ".tgz"],
            Format::TarBz2 => &[".tar.bz2", ".tbz2", ".tbz"],
            Format::TarXz => &[".tar.xz", ".txz"],
            Format::TarZst => &[".tar.zst", ".tzst"],
            Format::TarLz4 => &[".tar.lz4", ".tlz4"],
            Format::TarLzma => &[".tar.lzma", ".tlzma", ".tlz"],
            Format::TarLz => &[".tar.lz", ".tlz"],
            Format::TarBr => &[".tar.br"],
            Format::TarZ => &[".tar.z", ".taz"],
            Format::Tar => &[".tar", ".cbt"],
            Format::Zip => &[".zip", ".cbz", ".jar", ".apk", ".ipa", ".xpi", ".epub", ".exe"],
            Format::SevenZ => &[".7z", ".cb7", ".exe"],
            Format::Gz => &[".gz"],
            Format::Bz2 => &[".bz2"],
            Format::Xz => &[".xz"],
            Format::Zst => &[".zst"],
            Format::Lz4 => &[".lz4"],
            Format::Lzma => &[".lzma"],
            Format::Lz => &[".lz"],
            Format::Br => &[".br"],
            Format::Z => &[".z"],
            Format::Rar => &[".rar", ".cbr", ".exe"],
            Format::Cpio => &[".cpio"],
            Format::Ar => &[".deb", ".a", ".ar", ".lib"],
            Format::Rpm => &[".src.rpm", ".rpm"],
            Format::Cab => &[".cab"],
            Format::Lzh => &[".lzh", ".lha"],
            Format::DiskImage => &[".dmg", ".iso", ".cdr", ".sparseimage", ".toast"],
            Format::Pkg => &[".pkg", ".mpkg"],
            Format::Xar => &[".xar"],
        };
        for e in exts {
            if lower.ends_with(e) && lower.len() > e.len() {
                return file_name[..file_name.len() - e.len()].to_string();
            }
        }
        match file_name.rfind('.') {
            Some(i) if i > 0 => file_name[..i].to_string(),
            _ => format!("{file_name} contents"),
        }
    }
}

pub(crate) fn detect(path: &Path) -> Result<Format> {
    let mut head = [0u8; 512];
    let mut f = crate::volumes::open(path)?;
    let mut n = 0;
    while n < head.len() {
        match f.read(&mut head[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) => return Err(Error::Io(e, path.display().to_string())),
        }
    }
    let h = &head[..n];
    let name = crate::volumes::logical_name(path).to_ascii_lowercase();
    let tar_named = |exts: &[&str]| exts.iter().any(|e| name.ends_with(e));
    Ok(if h.starts_with(b"PK\x03\x04") || h.starts_with(b"PK\x05\x06") || h.starts_with(b"PK\x07\x08") {
        Format::Zip
    } else if h.starts_with(b"7z\xBC\xAF\x27\x1C") {
        Format::SevenZ
    } else if h.starts_with(b"Rar!\x1A\x07") {
        Format::Rar
    } else if h.starts_with(&[0x1F, 0x8B]) {
        if tar_named(&[".tar.gz", ".tgz"]) || inner_is_tar(path, Format::TarGz) {
            Format::TarGz
        } else {
            Format::Gz
        }
    } else if h.starts_with(b"BZh") {
        if tar_named(&[".tar.bz2", ".tbz2", ".tbz"]) || inner_is_tar(path, Format::TarBz2) {
            Format::TarBz2
        } else {
            Format::Bz2
        }
    } else if h.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0]) {
        if tar_named(&[".tar.xz", ".txz"]) || inner_is_tar(path, Format::TarXz) {
            Format::TarXz
        } else {
            Format::Xz
        }
    } else if h.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        if tar_named(&[".tar.zst", ".tzst"]) || inner_is_tar(path, Format::TarZst) {
            Format::TarZst
        } else {
            Format::Zst
        }
    } else if h.starts_with(&[0x04, 0x22, 0x4D, 0x18]) {
        if tar_named(&[".tar.lz4", ".tlz4"]) || inner_is_tar(path, Format::TarLz4) {
            Format::TarLz4
        } else {
            Format::Lz4
        }
    } else if h.starts_with(b"LZIP") {
        if tar_named(&[".tar.lz", ".tlz"]) || inner_is_tar(path, Format::TarLz) {
            Format::TarLz
        } else {
            Format::Lz
        }
    } else if h.starts_with(&[0x1F, 0x9D]) {
        if tar_named(&[".tar.z", ".taz"]) || inner_is_tar(path, Format::TarZ) {
            Format::TarZ
        } else {
            Format::Z
        }
    } else if n >= 262 && &h[257..262] == b"ustar" {
        Format::Tar
    } else if n >= 13 && h[0] < 225 && tar_named(&[".lzma", ".tlzma", ".tlz"]) {
        // LZMA "alone" has no signature: properties byte (< 225), then the dictionary size
        if tar_named(&[".tar.lzma", ".tlzma", ".tlz"]) || inner_is_tar(path, Format::TarLzma) {
            Format::TarLzma
        } else {
            Format::Lzma
        }
    } else if tar_named(&[".br"]) {
        // Brotli has no signature either: known by its name
        if tar_named(&[".tar.br"]) || inner_is_tar(path, Format::TarBr) {
            Format::TarBr
        } else {
            Format::Br
        }
    } else if (name.ends_with(".tar") || name.ends_with(".cbt")) && n >= 512 {
        Format::Tar // old (v7) tar without the "ustar" mark
    } else if h.starts_with(b"070701") || h.starts_with(b"070702") || h.starts_with(b"070707") || h.starts_with(&[0xC7, 0x71]) || h.starts_with(&[0x71, 0xC7]) {
        Format::Cpio
    } else if h.starts_with(b"!<arch>\n") {
        Format::Ar
    } else if h.starts_with(&[0xED, 0xAB, 0xEE, 0xDB]) {
        Format::Rpm
    } else if h.starts_with(b"MSCF") {
        Format::Cab
    } else if n >= 7 && h[2] == b'-' && (h[3] == b'l' || h[3] == b'p') && h[6] == b'-' {
        Format::Lzh // "-lh5-" at offset 2
    } else if h.starts_with(b"xar!") {
        if tar_named(&[".pkg", ".mpkg"]) { Format::Pkg } else { Format::Xar }
    } else if h.starts_with(b"MZ") {
        // a Windows program: maybe a self-extracting archive
        if crate::containers::sevenz_offset(path).is_some() {
            Format::SevenZ
        } else if crate::containers::has_zip_end(path) {
            Format::Zip
        } else if crate::containers::has_rar(path) {
            Format::Rar
        } else {
            return Err(Error::Format(format!("{} is a Windows program without an archive inside", path.display())));
        }
    } else if tar_named(&[".dmg", ".iso", ".cdr", ".sparseimage", ".toast"]) || is_iso(path) || is_udif(path) {
        Format::DiskImage
    } else {
        return Err(Error::Format(format!("{} is not an archive PackRat knows", path.display())));
    })
}

/// ISO 9660 ("CD001" in the first volume descriptor) or UDF ("NSR0" / "BEA01").
fn is_iso(path: &Path) -> bool {
    use std::io::{Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else { return false };
    let mut b = [0u8; 6];
    for at in [0x8000u64, 0x8800, 0x9000] {
        if f.seek(SeekFrom::Start(at)).is_ok() && f.read_exact(&mut b).is_ok() && (&b[1..6] == b"CD001" || &b[1..6] == b"BEA01" || &b[1..5] == b"NSR0") {
            return true;
        }
    }
    false
}

/// Apple's UDIF disk images end with a 512-byte "koly" block.
fn is_udif(path: &Path) -> bool {
    use std::io::{Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else { return false };
    let mut b = [0u8; 4];
    f.seek(SeekFrom::End(-512)).is_ok() && f.read_exact(&mut b).is_ok() && &b == b"koly"
}

/// Does the decompressed stream start with a tar header?
fn inner_is_tar(path: &Path, f: Format) -> bool {
    let Ok(mut r) = crate::streams::decoder(path, f) else { return false };
    let mut b = [0u8; 512];
    let mut n = 0;
    while n < b.len() {
        match r.read(&mut b[n..]) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    n >= 262 && &b[257..262] == b"ustar"
}
