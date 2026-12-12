// SPDX-License-Identifier: GPL-3.0-or-later
//! Compressed streams: gzip (flate2), bzip2, xz (liblzma), zstd — on their own (one file) or
//! around a tar.

use crate::safe::Sink;
use crate::walk::{Item, ProgressReader};
use crate::{io_err, CreateOptions, Entry, Error, Format, Observer, Result};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Counts the bytes read (compressed position, for progress).
pub(crate) struct Counting<R> {
    pub inner: R,
    pub count: Arc<AtomicU64>,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

fn wrap<R: Read + 'static>(r: R, f: Format) -> Result<Box<dyn Read>> {
    Ok(match f {
        Format::Gz | Format::TarGz => Box::new(flate2::read::MultiGzDecoder::new(r)),
        Format::Bz2 | Format::TarBz2 => Box::new(bzip2::read::MultiBzDecoder::new(r)),
        Format::Xz | Format::TarXz => Box::new(liblzma::read::XzDecoder::new_multi_decoder(r)),
        Format::Zst | Format::TarZst => Box::new(zstd::Decoder::new(r).map_err(io_err("zstd"))?),
        Format::Tar => Box::new(r),
        other => return Err(Error::Unsupported(format!("{} stream", other.name()))),
    })
}

/// The decompressed contents of `path` (format `f`).
pub(crate) fn decoder(path: &Path, f: Format) -> Result<Box<dyn Read>> {
    let file = File::open(path).map_err(io_err(path.display().to_string()))?;
    wrap(BufReader::new(file), f)
}

/// Like `decoder`, with the compressed position counted in `count`.
pub(crate) fn counted_decoder(path: &Path, f: Format, count: Arc<AtomicU64>) -> Result<Box<dyn Read>> {
    let file = File::open(path).map_err(io_err(path.display().to_string()))?;
    wrap(Counting { inner: BufReader::new(file), count }, f)
}

/// A compressing writer that must be finished explicitly.
pub(crate) enum Encoder {
    Plain(BufWriter<File>),
    Gz(flate2::write::GzEncoder<BufWriter<File>>),
    Bz2(bzip2::write::BzEncoder<BufWriter<File>>),
    Xz(liblzma::write::XzEncoder<BufWriter<File>>),
    Zst(zstd::Encoder<'static, BufWriter<File>>),
}

impl Write for Encoder {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self {
            Encoder::Plain(w) => w.write(b),
            Encoder::Gz(w) => w.write(b),
            Encoder::Bz2(w) => w.write(b),
            Encoder::Xz(w) => w.write(b),
            Encoder::Zst(w) => w.write(b),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Encoder::Plain(w) => w.flush(),
            Encoder::Gz(w) => w.flush(),
            Encoder::Bz2(w) => w.flush(),
            Encoder::Xz(w) => w.flush(),
            Encoder::Zst(w) => w.flush(),
        }
    }
}

impl Encoder {
    /// `level` 0…9 as in 7-Zip (0 = fastest these formats allow).
    pub(crate) fn new(path: &Path, f: Format, level: u32) -> Result<Encoder> {
        let file = BufWriter::new(File::create(path).map_err(io_err(path.display().to_string()))?);
        let l = level.min(9);
        Ok(match f {
            Format::Tar => Encoder::Plain(file),
            Format::Gz | Format::TarGz => Encoder::Gz(flate2::write::GzEncoder::new(file, flate2::Compression::new(l))),
            Format::Bz2 | Format::TarBz2 => Encoder::Bz2(bzip2::write::BzEncoder::new(file, bzip2::Compression::new(l.max(1)))),
            Format::Xz | Format::TarXz => Encoder::Xz(liblzma::write::XzEncoder::new(file, l)),
            // zstd levels go to 19: 7-Zip's 1…9 spread over 1…19
            Format::Zst | Format::TarZst => Encoder::Zst(zstd::Encoder::new(file, (l as i32 * 2).clamp(1, 19)).map_err(io_err("zstd"))?),
            other => return Err(Error::Unsupported(format!("{} stream", other.name()))),
        })
    }

    pub(crate) fn finish(self) -> Result<()> {
        let w = match self {
            Encoder::Plain(w) => w,
            Encoder::Gz(e) => e.finish().map_err(io_err("gzip"))?,
            Encoder::Bz2(e) => e.finish().map_err(io_err("bzip2"))?,
            Encoder::Xz(e) => e.finish().map_err(io_err("xz"))?,
            Encoder::Zst(e) => e.finish().map_err(io_err("zstd"))?,
        };
        let f = w.into_inner().map_err(|e| Error::Io(e.into_error(), "writing".into()))?;
        f.sync_all().map_err(io_err("writing"))
    }
}

fn inner_name(path: &Path, f: Format) -> String {
    let n = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    f.stem(&n)
}

pub(crate) fn list(path: &Path, f: Format) -> Result<Vec<Entry>> {
    let packed = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    // gzip keeps the size (mod 4 GiB) in its last 4 bytes; the others need a full read.
    let size = if f == Format::Gz && packed >= 18 {
        let mut b = [0u8; 4];
        let mut file = File::open(path).map_err(io_err(path.display().to_string()))?;
        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::End(-4)).map_err(io_err("gzip"))?;
        file.read_exact(&mut b).map_err(io_err("gzip"))?;
        u32::from_le_bytes(b) as u64
    } else {
        0
    };
    let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok();
    Ok(vec![Entry { name: inner_name(path, f), is_dir: false, is_symlink: false, size, packed, modified, encrypted: false, mode: None }])
}

pub(crate) fn extract(path: &Path, f: Format, sink: &mut Sink, obs: &mut dyn Observer) -> Result<()> {
    let count = Arc::new(AtomicU64::new(0));
    sink.total = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    sink.position = Some(count.clone());
    let mut r = counted_decoder(path, f, count)?;
    let e = list(path, f)?.remove(0);
    sink.file(&Entry { mode: None, ..e }, &mut r, obs)
}

pub(crate) fn create(tmp: &Path, item: &Item, f: Format, opts: &CreateOptions, obs: &mut dyn Observer) -> Result<()> {
    let mut enc = Encoder::new(tmp, f, opts.level)?;
    let src = File::open(&item.path).map_err(io_err(item.path.display().to_string()))?;
    let mut done = 0;
    let mut r = ProgressReader { inner: src, done: &mut done, total: item.size, name: &item.name, obs };
    std::io::copy(&mut r, &mut enc).map_err(|e| crate::walk::map_cancel(e, &item.name))?;
    enc.finish()
}
