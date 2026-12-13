// SPDX-License-Identifier: GPL-3.0-or-later
//! Mac extras in archives made on a Mac (ditto, Archive Utility, Finder "Compress", bsdtar):
//! "__MACOSX/dir/._name" (ZIP) or "dir/._name" (tar) hold the extended attributes of "dir/name"
//! in AppleDouble form. Read from the format's description (big-endian):
//!   header: magic 0x00051607, version 0x00020000, 16 filler bytes, entry count (u16);
//!   entries: id (u32), offset (u32), length (u32) — id 9 = Finder info (32 bytes, then macOS's
//!   "ATTR" block with the other attributes), id 2 = resource fork.
//!   ATTR block: "ATTR", debug tag, total size, data start, data length, 3 reserved words,
//!   flags (u16), count (u16), then per attribute: offset (u32), length (u32), flags (u16),
//!   name length (u8), name (NUL-terminated), padded to 4 bytes.

use std::path::Path;

/// Larger extras are extracted as ordinary files (resource forks are rarely this big).
pub(crate) const MAX_SIZE: u64 = 64 << 20;

/// The archive name of the file a "._" entry belongs to, if it is one.
pub(crate) fn owner_of(name: &str) -> Option<String> {
    let n = name.trim_start_matches("./");
    let n = n.strip_prefix("__MACOSX/").unwrap_or(n);
    let (dir, base) = match n.rfind('/') {
        Some(i) => (&n[..=i], &n[i + 1..]),
        None => ("", n),
    };
    let owner = base.strip_prefix("._")?;
    if owner.is_empty() {
        return None;
    }
    Some(format!("{dir}{owner}"))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4).map(|x| u32::from_be_bytes(x.try_into().unwrap()))
}
fn be16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at + 2).map(|x| u16::from_be_bytes(x.try_into().unwrap()))
}

/// The attributes (name, value) stored in AppleDouble data.
pub(crate) fn parse(b: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    if be32(b, 0) != Some(0x0005_1607) {
        return out;
    }
    let count = be16(b, 24).unwrap_or(0) as usize;
    for i in 0..count {
        let at = 26 + i * 12;
        let (Some(id), Some(off), Some(len)) = (be32(b, at), be32(b, at + 4), be32(b, at + 8)) else { break };
        let (off, len) = (off as usize, len as usize);
        let Some(data) = b.get(off..off + len) else { continue };
        match id {
            9 => {
                if let Some(fi) = data.get(..32) {
                    if fi.iter().any(|&x| x != 0) {
                        out.push(("com.apple.FinderInfo".into(), fi.to_vec()));
                    }
                }
                // macOS's extension: an "ATTR" block right after the Finder info (2 bytes padding)
                let a = off + 34;
                if b.get(a..a + 4) == Some(b"ATTR") {
                    let n = be16(b, a + 34).unwrap_or(0) as usize;
                    let mut p = a + 36;
                    for _ in 0..n {
                        let (Some(voff), Some(vlen)) = (be32(b, p), be32(b, p + 4)) else { break };
                        let Some(&nlen) = b.get(p + 10) else { break };
                        let Some(raw) = b.get(p + 11..p + 11 + nlen as usize) else { break };
                        let name = String::from_utf8_lossy(raw.split(|&c| c == 0).next().unwrap_or(raw)).into_owned();
                        if let Some(v) = b.get(voff as usize..voff as usize + vlen as usize) {
                            if !name.is_empty() {
                                out.push((name, v.to_vec()));
                            }
                        }
                        p = (p + 11 + nlen as usize + 3) & !3;
                    }
                }
            }
            2 if len > 0 && !data.windows(15).any(|w| w == b"intentionally l") => {
                out.push(("com.apple.ResourceFork".into(), data.to_vec()));
            }
            _ => {}
        }
    }
    out
}

/// Put the attributes onto `path` (best effort; never follows a symlink).
pub(crate) fn apply(path: &Path, data: &[u8]) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(p) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return };
    for (name, value) in parse(data) {
        let Ok(n) = std::ffi::CString::new(name) else { continue };
        // SAFETY: valid C strings and buffer for the duration of the call.
        unsafe {
            libc::setxattr(p.as_ptr(), n.as_ptr(), value.as_ptr().cast(), value.len(), 0, libc::XATTR_NOFOLLOW);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn owners() {
        assert_eq!(super::owner_of("__MACOSX/Folder/._photo.jpg").as_deref(), Some("Folder/photo.jpg"));
        assert_eq!(super::owner_of("Folder/._photo.jpg").as_deref(), Some("Folder/photo.jpg"));
        assert_eq!(super::owner_of("./._x").as_deref(), Some("x"));
        assert_eq!(super::owner_of("Folder/photo.jpg"), None);
        assert_eq!(super::owner_of("._"), None);
    }
}
