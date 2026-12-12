// SPDX-License-Identifier: GPL-3.0-or-later
//! tar archives (the `tar` crate, MIT/Apache), plain or compressed (see streams.rs).

use crate::safe::Sink;
use crate::streams::{counted_decoder, decoder, Encoder};
use crate::walk::{Item, ProgressReader};
use crate::{io_err, CreateOptions, Entry, Error, Format, Observer, Result};
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tar::EntryType;

fn entry_of<R: std::io::Read>(e: &tar::Entry<R>) -> Result<(Entry, EntryType)> {
    let h = e.header();
    let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
    let kind = h.entry_type();
    Ok((
        Entry {
            name,
            is_dir: kind == EntryType::Directory,
            is_symlink: kind == EntryType::Symlink,
            size: h.size().unwrap_or(0),
            packed: 0,
            modified: h.mtime().ok().map(|s| SystemTime::UNIX_EPOCH + Duration::from_secs(s)),
            encrypted: false,
            mode: h.mode().ok().map(|m| m & 0o7777),
        },
        kind,
    ))
}

fn terr(e: std::io::Error, ctx: &str) -> Error {
    crate::safe::classify(e, ctx)
}

pub(crate) fn list(path: &Path, f: Format) -> Result<Vec<Entry>> {
    let mut a = tar::Archive::new(decoder(path, f)?);
    let mut out = Vec::new();
    for e in a.entries().map_err(|e| terr(e, "tar"))? {
        let e = e.map_err(|e| terr(e, "tar"))?;
        let (entry, kind) = entry_of(&e)?;
        if matches!(kind, EntryType::XGlobalHeader | EntryType::XHeader | EntryType::GNULongName | EntryType::GNULongLink) {
            continue;
        }
        out.push(entry);
    }
    Ok(out)
}

pub(crate) fn extract(path: &Path, f: Format, sink: &mut Sink, obs: &mut dyn Observer) -> Result<()> {
    let count = Arc::new(AtomicU64::new(0));
    sink.total = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    sink.position = Some(count.clone());
    let mut a = tar::Archive::new(counted_decoder(path, f, count)?);
    for e in a.entries().map_err(|e| terr(e, "tar"))? {
        let mut e = e.map_err(|e| terr(e, "tar"))?;
        let (entry, kind) = entry_of(&e)?;
        match kind {
            EntryType::Directory => sink.dir(&entry, obs)?,
            EntryType::Symlink => {
                let t = e.link_name_bytes().map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
                sink.symlink(&entry, t, obs)?
            }
            EntryType::Link => {
                let t = e.link_name_bytes().map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
                sink.hardlink(&entry, &t, obs)?
            }
            EntryType::Regular | EntryType::Continuous | EntryType::GNUSparse => sink.file(&entry, &mut e, obs)?,
            _ => {} // devices, fifos, pax/GNU extension headers
        }
    }
    Ok(())
}

pub(crate) fn create(tmp: &Path, items: &[Item], f: Format, opts: &CreateOptions, obs: &mut dyn Observer) -> Result<()> {
    let enc = Encoder::new(tmp, f, opts.level)?;
    let mut b = tar::Builder::new(enc);
    b.follow_symlinks(false);
    let total: u64 = items.iter().map(|i| i.size).sum();
    let mut done = 0u64;
    for it in items {
        let mut h = tar::Header::new_gnu();
        h.set_mode(it.mode);
        h.set_mtime(it.modified.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0));
        if it.is_dir {
            h.set_entry_type(EntryType::Directory);
            h.set_size(0);
            b.append_data(&mut h, format!("{}/", it.name), std::io::empty()).map_err(io_err(it.name.clone()))?;
        } else if let Some(t) = &it.symlink {
            h.set_entry_type(EntryType::Symlink);
            h.set_size(0);
            b.append_link(&mut h, &it.name, t).map_err(io_err(it.name.clone()))?;
        } else {
            h.set_entry_type(EntryType::Regular);
            h.set_size(it.size);
            let src = std::fs::File::open(&it.path).map_err(io_err(it.path.display().to_string()))?;
            let r = ProgressReader { inner: src, done: &mut done, total, name: &it.name, obs };
            b.append_data(&mut h, &it.name, r).map_err(|e| crate::walk::map_cancel(e, &it.name))?;
        }
        if obs.cancelled() {
            return Err(Error::Cancelled);
        }
    }
    let enc = b.into_inner().map_err(io_err("finishing the archive"))?;
    enc.finish()
}
