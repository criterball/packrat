// SPDX-License-Identifier: GPL-3.0-or-later
//! Checksums of files (7-Zip's "CRC SHA" menu): CRC-32, CRC-64 (the xz/7-Zip one), SHA-1,
//! SHA-256, SHA-512. Folders are walked; every file gets its own line. Links are not followed.
//! Uses crc32fast and RustCrypto's sha1/sha2 (MIT/Apache); CRC-64 is computed here.

use crate::walk;
use crate::{io_err, Error, Observer, Result};
use sha1::Digest;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algo {
    Crc32,
    Crc64,
    Sha1,
    Sha256,
    Sha512,
}

impl Algo {
    pub const ALL: [Algo; 5] = [Algo::Crc32, Algo::Crc64, Algo::Sha1, Algo::Sha256, Algo::Sha512];

    pub fn name(self) -> &'static str {
        match self {
            Algo::Crc32 => "CRC-32",
            Algo::Crc64 => "CRC-64",
            Algo::Sha1 => "SHA-1",
            Algo::Sha256 => "SHA-256",
            Algo::Sha512 => "SHA-512",
        }
    }

    /// "crc32", "CRC-64", "sha256", … (case and dashes ignored).
    pub fn parse(s: &str) -> Option<Algo> {
        Some(match s.to_ascii_lowercase().replace(['-', '_'], "").as_str() {
            "crc32" | "crc" => Algo::Crc32,
            "crc64" => Algo::Crc64,
            "sha1" => Algo::Sha1,
            "sha256" => Algo::Sha256,
            "sha512" => Algo::Sha512,
            _ => return None,
        })
    }
}

/// The checksums of one file.
#[derive(Clone, Debug)]
pub struct FileSums {
    pub path: PathBuf,
    /// Shown name: the file's name, or its path inside a chosen folder ("Photos/IMG_1.jpg").
    pub name: String,
    pub size: u64,
    /// Lower-case hex, in the order the algorithms were asked for.
    pub sums: Vec<(Algo, String)>,
}

/// CRC-64/XZ (ECMA-182 polynomial, reflected), as used by xz and 7-Zip.
struct Crc64 {
    table: [u64; 256],
    value: u64,
}

impl Crc64 {
    fn new() -> Self {
        let mut table = [0u64; 256];
        for (i, t) in table.iter_mut().enumerate() {
            let mut c = i as u64;
            for _ in 0..8 {
                c = if c & 1 != 0 { (c >> 1) ^ 0xC96C_5795_D787_0F42 } else { c >> 1 };
            }
            *t = c;
        }
        Crc64 { table, value: !0 }
    }
    fn update(&mut self, data: &[u8]) {
        let mut c = self.value;
        for &b in data {
            c = self.table[((c ^ b as u64) & 0xFF) as usize] ^ (c >> 8);
        }
        self.value = c;
    }
    fn finish(&self) -> u64 {
        !self.value
    }
}

enum Hasher {
    Crc32(crc32fast::Hasher),
    Crc64(Box<Crc64>),
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
    Sha512(sha2::Sha512),
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Hasher {
    fn new(a: Algo) -> Hasher {
        match a {
            Algo::Crc32 => Hasher::Crc32(crc32fast::Hasher::new()),
            Algo::Crc64 => Hasher::Crc64(Box::new(Crc64::new())),
            Algo::Sha1 => Hasher::Sha1(sha1::Sha1::new()),
            Algo::Sha256 => Hasher::Sha256(sha2::Sha256::new()),
            Algo::Sha512 => Hasher::Sha512(sha2::Sha512::new()),
        }
    }
    fn update(&mut self, d: &[u8]) {
        match self {
            Hasher::Crc32(h) => h.update(d),
            Hasher::Crc64(h) => h.update(d),
            Hasher::Sha1(h) => h.update(d),
            Hasher::Sha256(h) => h.update(d),
            Hasher::Sha512(h) => h.update(d),
        }
    }
    fn finish(self) -> String {
        match self {
            Hasher::Crc32(h) => format!("{:08x}", h.finalize()),
            Hasher::Crc64(h) => format!("{:016x}", h.finish()),
            Hasher::Sha1(h) => hex(&h.finalize()),
            Hasher::Sha256(h) => hex(&h.finalize()),
            Hasher::Sha512(h) => hex(&h.finalize()),
        }
    }
}

/// Checksums of `inputs` (files; folders are walked). `each` gets every file's result as soon as
/// it is done.
pub fn checksums(inputs: &[PathBuf], algos: &[Algo], obs: &mut dyn Observer, each: &mut dyn FnMut(FileSums)) -> Result<()> {
    let files: Vec<walk::Item> = walk::collect(inputs, false)?.into_iter().filter(|i| !i.is_dir && i.symlink.is_none()).collect();
    let total: u64 = files.iter().map(|f| f.size).sum();
    let mut done = 0u64;
    let mut buf = vec![0u8; 1 << 20];
    for f in &files {
        let mut hs: Vec<Hasher> = algos.iter().map(|&a| Hasher::new(a)).collect();
        let mut r = std::fs::File::open(&f.path).map_err(io_err(f.path.display().to_string()))?;
        let mut size = 0u64;
        loop {
            if obs.cancelled() {
                return Err(Error::Cancelled);
            }
            let n = r.read(&mut buf).map_err(io_err(f.path.display().to_string()))?;
            if n == 0 {
                break;
            }
            for h in &mut hs {
                h.update(&buf[..n]);
            }
            size += n as u64;
            done += n as u64;
            obs.progress(done, total, &f.name);
        }
        let sums = algos.iter().copied().zip(hs.into_iter().map(Hasher::finish)).collect();
        each(FileSums { path: f.path.clone(), name: f.name.clone(), size, sums });
    }
    Ok(())
}

/// Checksum of one file (convenience for tests and simple callers).
pub fn checksum_file(path: &Path, algo: Algo) -> Result<String> {
    let mut out = None;
    checksums(&[path.to_path_buf()], &[algo], &mut crate::Quiet, &mut |f| out = f.sums.into_iter().next().map(|s| s.1))?;
    out.ok_or_else(|| Error::Unsupported(format!("{} is not a file", path.display())))
}
