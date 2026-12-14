// SPDX-License-Identifier: GPL-3.0-or-later
//! Split archives, as 7-Zip makes them: "name.7z.001", "name.7z.002", … are the bytes of one
//! archive cut into pieces. Reading joins them on the fly; writing cuts a finished archive into
//! pieces from its end, so at most one piece of extra disk space is needed.

use crate::{io_err, Error, Result};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub(crate) trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

/// "name.7z.003" -> Some(("name.7z", 3, 3)) (base, number, digits). Needs 3 or more digits.
fn split_name(p: &Path) -> Option<(String, u32, usize)> {
    let name = p.file_name()?.to_str()?;
    let dot = name.rfind('.')?;
    let num = &name[dot + 1..];
    if dot == 0 || num.len() < 3 || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((name[..dot].to_string(), num.parse().ok()?, num.len()))
}

fn part(p: &Path, base: &str, n: u32, digits: usize) -> PathBuf {
    p.with_file_name(format!("{base}.{n:0digits$}"))
}

/// Any piece of a split archive -> its first piece ("name.7z.003" -> "name.7z.001"); other paths
/// are returned unchanged.
pub fn first_volume(p: &Path) -> PathBuf {
    match split_name(p) {
        Some((base, n, digits)) if n != 1 && part(p, &base, 1, digits).exists() => part(p, &base, 1, digits),
        _ => p.to_path_buf(),
    }
}

/// The pieces of a split archive, in order (None when `p` is not the first piece of one).
pub(crate) fn pieces(p: &Path) -> Option<Vec<PathBuf>> {
    let (base, n, digits) = split_name(p)?;
    if n != 1 {
        return None;
    }
    let mut out = Vec::new();
    for i in 1.. {
        let q = part(p, &base, i, digits);
        if !q.is_file() {
            break;
        }
        out.push(q);
    }
    (!out.is_empty()).then_some(out)
}

/// The archive's name without the piece number ("name.7z.001" -> "name.7z").
pub(crate) fn logical_name(p: &Path) -> String {
    match split_name(p) {
        Some((base, _, _)) => base,
        None => p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default(),
    }
}

pub fn is_split(p: &Path) -> bool {
    pieces(p).is_some()
}

/// Total size in bytes (all pieces).
pub(crate) fn total_size(p: &Path) -> u64 {
    match pieces(p) {
        Some(v) => v.iter().filter_map(|q| std::fs::metadata(q).ok()).map(|m| m.len()).sum(),
        None => std::fs::metadata(p).map(|m| m.len()).unwrap_or(0),
    }
}

/// Open an archive for reading: one file, or all pieces of a split one joined together.
pub(crate) fn open(p: &Path) -> Result<Box<dyn ReadSeek>> {
    match pieces(p) {
        Some(v) if v.len() > 1 => {
            let mut files = Vec::new();
            let mut starts = Vec::new();
            let mut at = 0u64;
            for q in &v {
                let f = File::open(q).map_err(io_err(q.display().to_string()))?;
                let len = f.metadata().map_err(io_err(q.display().to_string()))?.len();
                starts.push(at);
                at += len;
                files.push(f);
            }
            Ok(Box::new(BufReader::with_capacity(256 * 1024, Joined { files, starts, total: at, pos: 0 })))
        }
        _ => {
            let f = File::open(p).map_err(io_err(p.display().to_string()))?;
            Ok(Box::new(BufReader::new(f)))
        }
    }
}

/// The pieces read as one file.
struct Joined {
    files: Vec<File>,
    starts: Vec<u64>,
    total: u64,
    pos: u64,
}

impl Read for Joined {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.total || buf.is_empty() {
            return Ok(0);
        }
        let i = self.starts.partition_point(|&s| s <= self.pos) - 1;
        let end = self.starts.get(i + 1).copied().unwrap_or(self.total);
        let want = buf.len().min((end - self.pos) as usize);
        let f = &mut self.files[i];
        f.seek(SeekFrom::Start(self.pos - self.starts[i]))?;
        let n = f.read(&mut buf[..want])?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "a piece of the split archive is shorter than expected"));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for Joined {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        let p = match to {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(d) => self.total as i128 + d as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
        };
        if p < 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before the start"));
        }
        self.pos = p as u64;
        Ok(self.pos)
    }
}

/// Name of piece `n` of the archive `archive` ("x.7z" -> "x.7z.003").
pub(crate) fn piece_name(archive: &Path, n: u32) -> PathBuf {
    let mut s = archive.as_os_str().to_owned();
    s.push(format!(".{n:03}"));
    PathBuf::from(s)
}

/// Refuse to make pieces where pieces of another archive already are (old extra pieces would
/// otherwise be read as part of the new archive).
pub(crate) fn check_free(archive: &Path) -> Result<()> {
    let first = piece_name(archive, 1);
    if first.exists() {
        return Err(Error::Io(std::io::Error::from(std::io::ErrorKind::AlreadyExists), format!("{} already exists", first.display())));
    }
    Ok(())
}

/// Cut the finished file `tmp` into pieces of `size` bytes named after `archive`
/// ("archive.001", …). When it fits into one piece it simply becomes `archive`.
/// Returns the paths written.
pub(crate) fn split(tmp: &Path, archive: &Path, size: u64) -> Result<Vec<PathBuf>> {
    let len = std::fs::metadata(tmp).map_err(io_err(tmp.display().to_string()))?.len();
    if size == 0 || len <= size {
        std::fs::rename(tmp, archive).map_err(io_err(archive.display().to_string()))?;
        return Ok(vec![archive.to_path_buf()]);
    }
    check_free(archive)?;
    let count = len.div_ceil(size) as u32;
    let mut made = Vec::new();
    let res = (|| -> Result<()> {
        let mut src = std::fs::OpenOptions::new().read(true).write(true).open(tmp).map_err(io_err(tmp.display().to_string()))?;
        for i in (1..count).rev() {
            let start = i as u64 * size;
            let out = piece_name(archive, i + 1);
            let part_tmp = crate::partial_name(&out);
            let mut w = File::create(&part_tmp).map_err(io_err(part_tmp.display().to_string()))?;
            src.seek(SeekFrom::Start(start)).map_err(io_err(tmp.display().to_string()))?;
            std::io::copy(&mut (&mut src).take(len.min(start + size) - start), &mut w).map_err(io_err(out.display().to_string()))?;
            w.sync_all().map_err(io_err(out.display().to_string()))?;
            std::fs::rename(&part_tmp, &out).map_err(io_err(out.display().to_string()))?;
            made.push(out);
            src.set_len(start).map_err(io_err(tmp.display().to_string()))?;
        }
        let first = piece_name(archive, 1);
        std::fs::rename(tmp, &first).map_err(io_err(first.display().to_string()))?;
        made.push(first);
        Ok(())
    })();
    if let Err(e) = res {
        for p in &made {
            let _ = std::fs::remove_file(p);
        }
        return Err(e);
    }
    made.reverse();
    Ok(made)
}

/// "100M", "4092m", "1.5G", "700000000" -> bytes (k/m/g are 1024-based, as in 7-Zip).
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mul) = match s.chars().last()?.to_ascii_lowercase() {
        'k' => (&s[..s.len() - 1], 1u64 << 10),
        'm' => (&s[..s.len() - 1], 1 << 20),
        'g' => (&s[..s.len() - 1], 1 << 30),
        'b' => (&s[..s.len() - 1], 1),
        _ => (s, 1),
    };
    let v: f64 = num.trim().parse().ok()?;
    (v > 0.0).then(|| (v * mul as f64) as u64).filter(|&b| b >= 1024)
}
