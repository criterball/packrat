// SPDX-License-Identifier: GPL-3.0-or-later
//! Extract-only containers: cpio, ar (and Debian .deb), RPM, Windows cabinets (.cab), LHA/LZH,
//! and the archive inside self-extracting Windows programs (.exe with 7z or ZIP inside).
//!
//! Every reader walks its archive and hands each item to a visitor, which either lists it or
//! passes it to the safe extractor (`Sink`): the same safety rules as every other format.
//! cpio, ar and RPM are read here (simple formats); CAB uses the `cab` crate (MIT) and LHA the
//! `delharc` crate (MIT/Apache).

use crate::safe::Sink;
use crate::walk;
use crate::{Entry, Error, Observer, Result};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, SystemTime};

pub(crate) enum Kind {
    Dir,
    File,
    Symlink(String),
    /// A hard link to an item met earlier (its archive name).
    Hardlink(String),
}

/// Gets every item; the reader is the item's data (whatever is not read is skipped).
pub(crate) type Visit<'a> = dyn FnMut(Entry, Kind, &mut dyn Read) -> Result<()> + 'a;

fn entry(name: String, kind: &Kind, size: u64, mode: Option<u32>, mtime: Option<SystemTime>) -> Entry {
    Entry {
        name,
        is_dir: matches!(kind, Kind::Dir),
        is_symlink: matches!(kind, Kind::Symlink(_)),
        size,
        packed: 0,
        modified: mtime,
        encrypted: false,
        mode,
    }
}

fn unix_time(secs: u64) -> Option<SystemTime> {
    (secs > 0).then(|| SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
}

fn bad(what: &str, m: impl std::fmt::Display) -> Error {
    Error::Format(format!("{what}: {m}"))
}

fn read_exact(r: &mut dyn Read, buf: &mut [u8], what: &str) -> Result<()> {
    r.read_exact(buf).map_err(|e| crate::safe::classify(e, what))
}

/// Skip `n` bytes of a stream.
fn skip(r: &mut dyn Read, n: u64, what: &str) -> Result<()> {
    let got = io::copy(&mut r.take(n), &mut io::sink()).map_err(|e| crate::safe::classify(e, what))?;
    if got < n {
        return Err(bad(what, "the archive ends too early"));
    }
    Ok(())
}

/// Hand one item to the visitor, then skip whatever it did not read.
fn give(visit: &mut Visit, e: Entry, kind: Kind, r: &mut dyn Read, what: &str) -> Result<()> {
    let size = if matches!(kind, Kind::File) { e.size } else { 0 };
    let mut t = r.take(size);
    visit(e, kind, &mut t)?;
    let rest = t.limit();
    skip(r, rest, what)
}

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

// ---------------------------------------------------------------- cpio

fn hex(b: &[u8], what: &str) -> Result<u64> {
    u64::from_str_radix(std::str::from_utf8(b).map_err(|_| bad(what, "bad header"))?, 16).map_err(|_| bad(what, "bad header"))
}

fn oct(b: &[u8], what: &str) -> Result<u64> {
    u64::from_str_radix(std::str::from_utf8(b).map_err(|_| bad(what, "bad header"))?.trim_matches(|c: char| c == ' ' || c == '\0'), 8)
        .map_err(|_| bad(what, "bad header"))
}

/// cpio archives: "newc" (070701), "crc" (070702), "odc" (070707) and old binary (either byte order).
pub(crate) fn cpio(r: &mut dyn Read, visit: &mut Visit) -> Result<()> {
    const W: &str = "cpio";
    // newc/crc: hard-linked files carry their data only on the last name
    let mut pending: std::collections::HashMap<(u64, u64), Vec<Entry>> = Default::default();
    let mut pos: u64 = 0;
    loop {
        let mut magic = [0u8; 6];
        match r.read(&mut magic[..1]) {
            Ok(0) => return Ok(()), // end without a trailer: accept
            Ok(_) => {}
            Err(e) => return Err(crate::safe::classify(e, W)),
        }
        // old binary format starts with 0x71C7 (2 bytes)
        let mut second = [0u8; 1];
        read_exact(r, &mut second, W)?;
        magic[1] = second[0];
        let (name, mode, size, mtime, ino, nlink, pad4) = if magic[..2] == [0xC7, 0x71] || magic[..2] == [0x71, 0xC7] {
            let le = magic[0] == 0xC7;
            let mut h = [0u8; 24];
            read_exact(r, &mut h, W)?;
            let u16_at = |i: usize| if le { u16::from_le_bytes([h[i], h[i + 1]]) } else { u16::from_be_bytes([h[i], h[i + 1]]) } as u64;
            let (dev, ino, mode, nlink) = (u16_at(0), u16_at(2), u16_at(4), u16_at(10));
            let mtime = (u16_at(14) << 16) | u16_at(16);
            let namesize = u16_at(18);
            let size = (u16_at(20) << 16) | u16_at(22);
            let mut name = vec![0u8; namesize as usize + (namesize as usize & 1)];
            read_exact(r, &mut name, W)?;
            pos += 26 + name.len() as u64;
            let _ = dev;
            (name, mode as u32, size, mtime, ino, nlink, false)
        } else {
            read_exact(r, &mut magic[2..], W)?;
            match &magic {
                b"070701" | b"070702" => {
                    let mut h = [0u8; 104];
                    read_exact(r, &mut h, W)?;
                    let f = |i: usize| hex(&h[i * 8..i * 8 + 8], W);
                    let (ino, mode, nlink, mtime, size, dmaj, dmin, namesize) = (f(0)?, f(1)?, f(4)?, f(5)?, f(6)?, f(7)?, f(8)?, f(11)?);
                    let mut name = vec![0u8; namesize as usize];
                    read_exact(r, &mut name, W)?;
                    pos += 110 + namesize;
                    let pad = (4 - pos % 4) % 4;
                    skip(r, pad, W)?;
                    pos += pad;
                    (name, mode as u32, size, mtime, ino ^ (dmaj << 40) ^ (dmin << 52), nlink, true)
                }
                b"070707" => {
                    let mut h = [0u8; 70];
                    read_exact(r, &mut h, W)?;
                    let mode = oct(&h[12..18], W)?;
                    let ino = oct(&h[6..12], W)?;
                    let nlink = oct(&h[30..36], W)?;
                    let mtime = oct(&h[42..53], W)?;
                    let namesize = oct(&h[53..59], W)?;
                    let size = oct(&h[59..70], W)?;
                    let mut name = vec![0u8; namesize as usize];
                    read_exact(r, &mut name, W)?;
                    pos += 76 + namesize;
                    (name, mode as u32, size, mtime, ino, nlink, false)
                }
                _ => return Err(bad(W, "not a cpio archive (or damaged)")),
            }
        };
        let name = String::from_utf8_lossy(&name).trim_end_matches('\0').to_string();
        if name == "TRAILER!!!" {
            return Ok(());
        }
        let kind_bits = mode & S_IFMT;
        let perm = Some(mode & 0o7777);
        let when = unix_time(mtime);
        let data_pad = |size: u64| if pad4 { (4 - size % 4) % 4 } else if magic[..2] == [0xC7, 0x71] || magic[..2] == [0x71, 0xC7] { size & 1 } else { 0 };
        match kind_bits {
            S_IFDIR => give(visit, entry(name, &Kind::Dir, 0, perm, when), Kind::Dir, r, W)?,
            S_IFLNK => {
                let mut t = vec![0u8; size as usize];
                read_exact(r, &mut t, W)?;
                let target = String::from_utf8_lossy(&t).into_owned();
                let k = Kind::Symlink(target.clone());
                visit(entry(name, &k, 0, perm, when), Kind::Symlink(target), &mut io::empty())?;
            }
            S_IFREG | 0 => {
                if pad4 && nlink > 1 && size == 0 {
                    // newc: a hard link whose data comes with a later name of the same file
                    pending.entry((ino, 0)).or_default().push(entry(name, &Kind::File, 0, perm, when));
                } else {
                    let e = entry(name.clone(), &Kind::File, size, perm, when);
                    give(visit, e, Kind::File, r, W)?;
                    if let Some(links) = pending.remove(&(ino, 0)) {
                        for l in links {
                            let k = Kind::Hardlink(name.clone());
                            visit(Entry { size, ..l }, k, &mut io::empty())?;
                        }
                    }
                }
            }
            _ => skip(r, size, W)?, // devices, fifos, sockets: left out
        }
        let pad = data_pad(size);
        skip(r, pad, W)?;
        pos += size + pad;
    }
}

// ---------------------------------------------------------------- ar (.a, .deb)

/// Unix ar archives (GNU and BSD long names). A Debian package (.deb) is one: it holds
/// debian-binary, control.tar.* and data.tar.* (open data.tar.* to get the files).
pub(crate) fn ar(r: &mut dyn Read, visit: &mut Visit) -> Result<()> {
    const W: &str = "ar";
    let mut magic = [0u8; 8];
    read_exact(r, &mut magic, W)?;
    if &magic != b"!<arch>\n" {
        return Err(bad(W, "not an ar archive"));
    }
    let mut long_names: Vec<u8> = Vec::new();
    loop {
        let mut h = [0u8; 60];
        match r.read(&mut h[..1]) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(e) => return Err(crate::safe::classify(e, W)),
        }
        if h[0] == b'\n' {
            continue; // padding byte
        }
        read_exact(r, &mut h[1..], W)?;
        if &h[58..60] != b"`\n" {
            return Err(bad(W, "damaged header"));
        }
        let field = |a: usize, b: usize| String::from_utf8_lossy(&h[a..b]).trim().to_string();
        let raw = field(0, 16);
        let mtime: u64 = field(16, 28).parse().unwrap_or(0);
        let mode = u32::from_str_radix(&field(40, 48), 8).ok().map(|m| m & 0o7777);
        let mut size: u64 = field(48, 58).parse().map_err(|_| bad(W, "damaged header"))?;
        let name = if raw == "/" || raw == "/SYM64/" || raw == "__.SYMDEF" || raw == "__.SYMDEF SORTED" {
            skip(r, size + (size & 1), W)?; // symbol tables
            continue;
        } else if raw == "//" {
            long_names = vec![0; size as usize];
            read_exact(r, &mut long_names, W)?;
            skip(r, size & 1, W)?;
            continue;
        } else if let Some(n) = raw.strip_prefix("#1/") {
            // BSD: the name is the first n bytes of the data
            let n: u64 = n.parse().map_err(|_| bad(W, "damaged header"))?;
            let mut b = vec![0u8; n as usize];
            read_exact(r, &mut b, W)?;
            size -= n;
            String::from_utf8_lossy(&b).trim_end_matches('\0').to_string()
        } else if let Some(off) = raw.strip_prefix('/').and_then(|o| o.parse::<usize>().ok()) {
            let rest = long_names.get(off..).unwrap_or(&[]);
            let end = rest.iter().position(|&c| c == b'\n').unwrap_or(rest.len());
            String::from_utf8_lossy(&rest[..end]).trim_end_matches('/').to_string()
        } else {
            raw.trim_end_matches('/').to_string()
        };
        give(visit, entry(name, &Kind::File, size, mode, unix_time(mtime)), Kind::File, r, W)?;
        skip(r, size & 1, W)?;
    }
}

// ---------------------------------------------------------------- RPM

/// RPM packages: lead, signature header, header, then the files as a compressed cpio.
pub(crate) fn rpm(mut r: Box<dyn Read>, visit: &mut Visit) -> Result<()> {
    const W: &str = "RPM";
    let mut lead = [0u8; 96];
    read_exact(&mut r, &mut lead, W)?;
    if lead[..4] != [0xED, 0xAB, 0xEE, 0xDB] {
        return Err(bad(W, "not an RPM package"));
    }
    for signature in [true, false] {
        let mut h = [0u8; 16];
        read_exact(&mut r, &mut h, W)?;
        if h[..3] != [0x8E, 0xAD, 0xE8] {
            return Err(bad(W, "damaged header"));
        }
        let count = u32::from_be_bytes([h[8], h[9], h[10], h[11]]) as u64;
        let data = u32::from_be_bytes([h[12], h[13], h[14], h[15]]) as u64;
        let mut len = count * 16 + data;
        if signature {
            len += (8 - (16 + len) % 8) % 8; // the signature is padded to 8 bytes
        }
        skip(&mut r, len, W)?;
    }
    // the payload: cpio, usually compressed (gzip, xz, zstd, bzip2 or lzma)
    let mut head = [0u8; 6];
    read_exact(&mut r, &mut head, W)?;
    let f = if head.starts_with(&[0x1F, 0x8B]) {
        crate::Format::Gz
    } else if head.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0]) {
        crate::Format::Xz
    } else if head.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        crate::Format::Zst
    } else if head.starts_with(b"BZh") {
        crate::Format::Bz2
    } else if head.starts_with(b"0707") || head.starts_with(&[0xC7, 0x71]) {
        crate::Format::Tar // plain cpio ("Tar" = no compression for wrap)
    } else {
        crate::Format::Lzma
    };
    let joined = io::Cursor::new(head.to_vec()).chain(r);
    let mut payload = crate::streams::wrap(joined, f)?;
    cpio(&mut payload, visit)
}

// ---------------------------------------------------------------- CAB

/// Windows cabinet files (MSZIP, LZX, uncompressed; not Quantum, not multi-cabinet sets).
pub(crate) fn cab(path: &Path, visit: &mut Visit) -> Result<()> {
    const W: &str = "CAB";
    let f = crate::volumes::open(path)?;
    let mut c = ::cab::Cabinet::new(f).map_err(|e| bad(W, e))?;
    let mut items = Vec::new();
    for folder in c.folder_entries() {
        if let ::cab::CompressionType::Quantum(..) = folder.compression_type() {
            return Err(Error::Unsupported("Quantum-compressed cabinets".into()));
        }
        for file in folder.file_entries() {
            // cabinets store local time
            let mtime = file
                .datetime()
                .and_then(|d| walk::from_local(d.year(), u8::from(d.month()) as u32, d.day() as u32, d.hour() as u32, d.minute() as u32, d.second() as u32));
            let mode = Some(if file.is_read_only() { 0o444 } else { 0o644 } | if file.is_exec() { 0o111 } else { 0 });
            items.push((file.name().to_string(), file.uncompressed_size() as u64, mode, mtime));
        }
    }
    for (name, size, mode, mtime) in items {
        let mut rd = c.read_file(&name).map_err(|e| bad(W, e))?;
        let shown = name.replace('\\', "/");
        visit(entry(shown, &Kind::File, size, mode, mtime), Kind::File, &mut rd)?;
    }
    Ok(())
}

// ---------------------------------------------------------------- LHA / LZH

/// LHA/LZH archives (methods lh0–lh7, lhx, lz4/lz5/lzs, pm0–pm2).
pub(crate) fn lzh(path: &Path, visit: &mut Visit) -> Result<()> {
    const W: &str = "LHA";
    let mut rd = delharc::parse_file(path).map_err(|e| crate::safe::classify(e, W))?;
    loop {
        let h = rd.header();
        let name = h.parse_pathname_to_str().replace('\\', "/");
        let mode = h.parse_unix_permissions().map(|p| p.bits() as u32 & 0o7777);
        let mtime = match h.parse_last_modified() {
            delharc::TimestampResult::Utc(t) => Some(SystemTime::from(t)),
            delharc::TimestampResult::Naive(n) => {
                use chrono::{Datelike, Timelike};
                walk::from_local(n.year(), n.month(), n.day(), n.hour(), n.minute(), n.second())
            }
            delharc::TimestampResult::None => None,
        };
        let size = h.original_size;
        if h.is_directory() {
            visit(entry(name, &Kind::Dir, 0, mode, mtime), Kind::Dir, &mut io::empty())?;
        } else if !rd.is_decoder_supported() {
            return Err(Error::Unsupported(format!("LHA method {} ({name})", String::from_utf8_lossy(&h.compression))));
        } else {
            let mut checked = Checked { inner: &mut rd, left: size };
            visit(entry(name.clone(), &Kind::File, size, mode, mtime), Kind::File, &mut checked)?;
            io::copy(&mut checked, &mut io::sink()).map_err(|e| crate::safe::classify(e, &name))?;
            rd.crc_check().map_err(|_| bad(W, format!("{name}: checksum does not match (damaged)")))?;
        }
        if !rd.next_file().map_err(|e| bad(W, e))? {
            return Ok(());
        }
    }
}

/// Reads exactly the item's size from the LHA decoder.
struct Checked<'a, R: Read> {
    inner: &'a mut R,
    left: u64,
}

impl<R: Read> Read for Checked<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(self.left) as usize;
        let got = self.inner.read(&mut buf[..n])?;
        self.left -= got as u64;
        Ok(got)
    }
}

// ---------------------------------------------------------------- self-extracting programs

const SEVENZ_SIG: [u8; 6] = *b"7z\xBC\xAF\x27\x1C";

/// Where the 7z archive starts inside a Windows program ("MZ…"), if there is one. The start
/// header's checksum must match, so a stray signature in the program code is not taken.
pub(crate) fn sevenz_offset(path: &Path) -> Option<u64> {
    let mut f = std::fs::File::open(path).ok()?;
    let mut head = [0u8; 2];
    f.read_exact(&mut head).ok()?;
    if &head != b"MZ" {
        return None;
    }
    let len = f.metadata().ok()?.len();
    let limit = len.min(256 << 20);
    let mut buf = vec![0u8; 1 << 20];
    let mut at = 0u64;
    while at < limit {
        f.seek(SeekFrom::Start(at)).ok()?;
        let n = f.read(&mut buf).ok()?;
        if n < 32 {
            return None;
        }
        for i in 0..n.saturating_sub(31) {
            if buf[i..i + 6] == SEVENZ_SIG {
                let crc = u32::from_le_bytes([buf[i + 8], buf[i + 9], buf[i + 10], buf[i + 11]]);
                if crc32fast::hash(&buf[i + 12..i + 32]) == crc {
                    return Some(at + i as u64);
                }
            }
        }
        at += (n - 31) as u64;
    }
    None
}

/// A reader that makes the archive inside a bigger file look like a file of its own.
pub(crate) struct Offset<R> {
    pub inner: R,
    pub base: u64,
}

impl<R: Read> Read for Offset<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<R: Seek> Seek for Offset<R> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let p = match to {
            SeekFrom::Start(n) => self.inner.seek(SeekFrom::Start(self.base + n))?,
            other => self.inner.seek(other)?,
        };
        p.checked_sub(self.base).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before the archive"))
    }
}

/// A RAR signature in the first 4 MiB of a program (self-extracting RAR; the helper finds it).
pub(crate) fn has_rar(path: &Path) -> bool {
    let Ok(f) = std::fs::File::open(path) else { return false };
    let mut b = Vec::new();
    if f.take(4 << 20).read_to_end(&mut b).is_err() {
        return false;
    }
    b.windows(6).any(|w| w == b"Rar!\x1a\x07")
}

/// Does a ZIP's end record sit at the end of this (program) file?
pub(crate) fn has_zip_end(path: &Path) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else { return false };
    let Ok(len) = f.metadata().map(|m| m.len()) else { return false };
    let back = len.min(65_557);
    if f.seek(SeekFrom::Start(len - back)).is_err() {
        return false;
    }
    let mut b = Vec::new();
    if f.read_to_end(&mut b).is_err() {
        return false;
    }
    b.windows(4).any(|w| w == b"PK\x05\x06")
}

// ---------------------------------------------------------------- listing and extracting

pub(crate) fn list(walker: impl FnOnce(&mut Visit) -> Result<()>) -> Result<Vec<Entry>> {
    let mut out = Vec::new();
    walker(&mut |e, _, _| {
        out.push(e);
        Ok(())
    })?;
    Ok(out)
}

pub(crate) fn extract(sink: &mut Sink, obs: &mut dyn Observer, walker: impl FnOnce(&mut Visit) -> Result<()>) -> Result<()> {
    walker(&mut |e, k, r| match k {
        Kind::Dir => sink.dir(&e, obs),
        Kind::File => sink.file(&e, r, obs),
        Kind::Symlink(t) => sink.symlink(&e, t, obs),
        Kind::Hardlink(t) => sink.hardlink(&e, &t, obs),
    })
}

/// The whole file as a counted stream (progress = bytes of the archive read).
pub(crate) fn counted(path: &Path, sink: &mut Sink) -> Result<Box<dyn Read>> {
    let count = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    sink.total = crate::volumes::total_size(path);
    sink.position = Some(count.clone());
    Ok(Box::new(crate::streams::Counting { inner: crate::volumes::open(path)?, count }))
}

pub(crate) fn open(path: &Path) -> Result<Box<dyn Read>> {
    Ok(Box::new(crate::volumes::open(path)?))
}
