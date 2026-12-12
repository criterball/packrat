// SPDX-License-Identifier: GPL-3.0-or-later
//! Collecting the files and folders to put into a new archive.

use crate::{io_err, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Clone, Debug)]
pub(crate) struct Item {
    /// Where it is on disk.
    pub path: PathBuf,
    /// Its name in the archive ('/'-separated, relative).
    pub name: String,
    pub is_dir: bool,
    /// Symbolic links are stored as links (target), never followed.
    pub symlink: Option<String>,
    pub size: u64,
    pub mode: u32,
    pub modified: SystemTime,
}

/// Mac bookkeeping files that should not end up in archives for other systems.
pub(crate) fn mac_junk(name: &str) -> bool {
    name == ".DS_Store" || name.starts_with("._") || name == "__MACOSX" || name == ".Spotlight-V100" || name == ".Trashes" || name == ".fseventsd"
}

/// Every input, folders recursively (in name order, folders before their contents). Items are
/// named relative to their input's parent folder ("Photos/IMG_1.jpg" for input …/Photos).
pub(crate) fn collect(inputs: &[PathBuf], skip_junk: bool) -> Result<Vec<Item>> {
    let mut out = Vec::new();
    for input in inputs {
        let name = input.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "root".into());
        add(input, &name, skip_junk, &mut out)?;
    }
    Ok(out)
}

fn add(path: &Path, name: &str, skip_junk: bool, out: &mut Vec<Item>) -> Result<()> {
    let base = name.rsplit('/').next().unwrap_or(name);
    if skip_junk && mac_junk(base) {
        return Ok(());
    }
    let m = fs::symlink_metadata(path).map_err(io_err(path.display().to_string()))?;
    use std::os::unix::fs::PermissionsExt;
    let mode = m.permissions().mode() & 0o7777;
    let modified = m.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    if m.file_type().is_symlink() {
        let t = fs::read_link(path).map_err(io_err(path.display().to_string()))?;
        out.push(Item { path: path.into(), name: name.into(), is_dir: false, symlink: Some(t.to_string_lossy().into_owned()), size: 0, mode, modified });
    } else if m.is_dir() {
        out.push(Item { path: path.into(), name: name.into(), is_dir: true, symlink: None, size: 0, mode, modified });
        let mut kids: Vec<_> = fs::read_dir(path).map_err(io_err(path.display().to_string()))?.filter_map(|e| e.ok()).collect();
        kids.sort_by_key(|e| e.file_name());
        for k in kids {
            add(&k.path(), &format!("{name}/{}", k.file_name().to_string_lossy()), skip_junk, out)?;
        }
    } else if m.is_file() {
        out.push(Item { path: path.into(), name: name.into(), is_dir: false, symlink: None, size: m.len(), mode, modified });
    }
    // sockets, devices, pipes: left out
    Ok(())
}

/// Reads a file while reporting progress and honouring cancellation.
pub(crate) struct ProgressReader<'a, R> {
    pub inner: R,
    pub done: &'a mut u64,
    pub total: u64,
    pub name: &'a str,
    pub obs: &'a mut dyn crate::Observer,
}

impl<R: std::io::Read> std::io::Read for ProgressReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.obs.cancelled() {
            return Err(std::io::Error::other("packrat: cancelled"));
        }
        let n = self.inner.read(buf)?;
        *self.done += n as u64;
        self.obs.progress(*self.done, self.total, self.name);
        Ok(n)
    }
}

/// An I/O error that is really our cancellation.
pub(crate) fn map_cancel(e: std::io::Error, ctx: &str) -> crate::Error {
    if e.to_string().contains("packrat: cancelled") {
        crate::Error::Cancelled
    } else {
        crate::Error::Io(e, ctx.to_string())
    }
}

/// Local-time calendar fields of a moment (for ZIP's DOS times).
pub(crate) fn local_fields(t: SystemTime) -> (i32, u32, u32, u32, u32, u32) {
    let secs = t.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs() as libc::time_t).unwrap_or(0);
    // SAFETY: localtime_r writes into our tm struct.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&secs, &mut tm) };
    (tm.tm_year + 1900, (tm.tm_mon + 1) as u32, tm.tm_mday as u32, tm.tm_hour as u32, tm.tm_min as u32, tm.tm_sec as u32)
}

/// The moment of local-time calendar fields.
pub(crate) fn from_local(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<SystemTime> {
    // SAFETY: mktime reads/normalises our tm struct.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = y - 1900;
    tm.tm_mon = mo as i32 - 1;
    tm.tm_mday = d as i32;
    tm.tm_hour = h as i32;
    tm.tm_min = mi as i32;
    tm.tm_sec = s as i32;
    tm.tm_isdst = -1;
    let t = unsafe { libc::mktime(&mut tm) };
    (t >= 0).then(|| SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(t as u64))
}
