// SPDX-License-Identifier: GPL-3.0-or-later
//! ZIP (via the `zip` crate, MIT): Deflate/Store/BZip2/Zstd/LZMA reading, Deflate writing,
//! AES-256 passwords, or ZipCrypto when asked (weak, but opens in every zip tool).

use crate::safe::Sink;
use crate::walk::{self, Item, ProgressReader};
use crate::{io_err, CreateOptions, Entry, Error, Observer, Result};
use std::fs::File;
use std::io::BufWriter;
use std::path::Path;
use zip::result::ZipError;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, DateTime, ZipArchive, ZipWriter};

fn zerr(e: ZipError, ctx: &str) -> Error {
    match e {
        ZipError::InvalidPassword => Error::Password { wrong: true },
        ZipError::UnsupportedArchive(m) if m == ZipError::PASSWORD_REQUIRED => Error::Password { wrong: false },
        ZipError::UnsupportedArchive(m) => Error::Unsupported(m.to_string()),
        ZipError::Io(io) => crate::safe::classify(io, ctx),
        other => Error::Format(format!("{ctx}: {other}")),
    }
}

pub(crate) fn open(path: &Path) -> Result<ZipArchive<Box<dyn crate::volumes::ReadSeek>>> {
    ZipArchive::new(crate::volumes::open(path)?).map_err(|e| zerr(e, &path.display().to_string()))
}

fn to_time(d: Option<DateTime>) -> Option<std::time::SystemTime> {
    let d = d?;
    walk::from_local(d.year() as i32, d.month() as u32, d.day() as u32, d.hour() as u32, d.minute() as u32, d.second() as u32)
}

pub(crate) fn list(path: &Path, _password: Option<&str>) -> Result<Vec<Entry>> {
    let mut z = open(path)?;
    let mut out = Vec::with_capacity(z.len());
    for i in 0..z.len() {
        let f = z.by_index_raw(i).map_err(|e| zerr(e, "entry"))?;
        out.push(Entry {
            name: f.name().map_err(|e| zerr(e, "name"))?.into_owned(),
            is_dir: f.is_dir(),
            is_symlink: f.is_symlink(),
            size: f.size(),
            packed: f.compressed_size(),
            modified: to_time(f.last_modified()),
            encrypted: f.encrypted(),
            mode: f.unix_mode().map(|m| m & 0o7777),
        });
    }
    Ok(out)
}

pub(crate) fn extract(path: &Path, password: Option<&str>, sink: &mut Sink, obs: &mut dyn Observer) -> Result<()> {
    let entries = list(path, password)?;
    sink.total = entries.iter().map(|e| e.size).sum();
    let mut z = open(path)?;
    for (i, e) in entries.iter().enumerate() {
        let mut f = match password {
            Some(p) if e.encrypted => z.by_index_decrypt(i, p.as_bytes()),
            _ => z.by_index(i),
        }
        .map_err(|err| zerr(err, &e.name))?;
        if e.is_dir {
            sink.dir(e, obs)?;
        } else if e.is_symlink {
            let mut t = String::new();
            std::io::Read::read_to_string(&mut f, &mut t).map_err(|err| crate::safe::classify(err, &e.name))?;
            sink.symlink(e, t, obs)?;
        } else {
            sink.file(e, &mut f, obs)?;
        }
    }
    Ok(())
}

fn dos_time(t: std::time::SystemTime) -> DateTime {
    let (y, mo, d, h, mi, s) = walk::local_fields(t);
    DateTime::from_date_and_time(y.clamp(1980, 2107) as u16, mo as u8, d as u8, h as u8, mi as u8, s as u8).unwrap_or_default()
}

pub(crate) fn create(tmp: &Path, items: &[Item], opts: &CreateOptions, obs: &mut dyn Observer) -> Result<()> {
    let f = File::create(tmp).map_err(io_err(tmp.display().to_string()))?;
    let mut z = ZipWriter::new(BufWriter::new(f));
    write_items(&mut z, items, opts, obs)?;
    z.finish().map_err(|e| zerr(e, "finishing the archive"))?;
    Ok(())
}

/// A new archive at `tmp`: the items of `old` whose names are not in `replaced` (copied as they
/// are, still compressed and encrypted), then `items`.
pub(crate) fn update(
    old: &Path,
    tmp: &Path,
    items: &[Item],
    replaced: &std::collections::HashSet<String>,
    opts: &CreateOptions,
    obs: &mut dyn Observer,
) -> Result<()> {
    let mut src = open(old)?;
    let f = File::create(tmp).map_err(io_err(tmp.display().to_string()))?;
    let mut z = ZipWriter::new(BufWriter::new(f));
    for i in 0..src.len() {
        let e = src.by_index_raw(i).map_err(|e| zerr(e, "entry"))?;
        let name = e.name().map_err(|e| zerr(e, "name"))?.into_owned();
        if replaced.contains(crate::update::key(&name)) {
            continue;
        }
        z.raw_copy_file(e).map_err(|e| zerr(e, &name))?;
        if obs.cancelled() {
            return Err(Error::Cancelled);
        }
    }
    write_items(&mut z, items, opts, obs)?;
    z.finish().map_err(|e| zerr(e, "finishing the archive"))?;
    Ok(())
}

fn write_items<W: std::io::Write + std::io::Seek>(z: &mut ZipWriter<W>, items: &[Item], opts: &CreateOptions, obs: &mut dyn Observer) -> Result<()> {
    let total: u64 = items.iter().map(|i| i.size).sum();
    let mut done = 0u64;
    let method = if opts.level == 0 { CompressionMethod::Stored } else { CompressionMethod::Deflated };
    for it in items {
        let mut o = SimpleFileOptions::default()
            .compression_method(method)
            .compression_level(if opts.level == 0 { None } else { Some(opts.level.clamp(1, 9) as i64) })
            .last_modified_time(dos_time(it.modified))
            .unix_permissions(it.mode)
            .large_file(it.size >= 0xFFFF_FFFF);
        match &opts.password {
            // ZipCrypto: the zip crate offers it only through its version-pinned unstable API
            Some(p) if opts.zip_crypto => {
                use zip::unstable::write::FileOptionsExt;
                o = o.with_deprecated_encryption(p.as_bytes()).map_err(|e| zerr(e, "ZipCrypto password"))?;
            }
            Some(p) => o = o.with_aes_encryption(AesMode::Aes256, p),
            None => {}
        }
        if it.is_dir {
            z.add_directory(format!("{}/", it.name), o).map_err(|e| zerr(e, &it.name))?;
        } else if let Some(t) = &it.symlink {
            z.add_symlink(&it.name, t, o).map_err(|e| zerr(e, &it.name))?;
        } else {
            z.start_file(&it.name, o).map_err(|e| zerr(e, &it.name))?;
            let src = File::open(&it.path).map_err(io_err(it.path.display().to_string()))?;
            let mut r = ProgressReader { inner: src, done: &mut done, total, name: &it.name, obs };
            std::io::copy(&mut r, z).map_err(|e| walk::map_cancel(e, &it.name))?;
        }
        if obs.cancelled() {
            return Err(Error::Cancelled);
        }
    }
    Ok(())
}
