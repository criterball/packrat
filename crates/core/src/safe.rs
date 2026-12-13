// SPDX-License-Identifier: GPL-3.0-or-later
//! Writing extracted items safely: paths cannot leave the target folder (no absolute paths, no
//! "..", no writing through symlinks), files appear only when complete (written under a
//! temporary name, then renamed), symlinks are created last, set-id bits are never restored.

use crate::{io_err, Entry, Error, Observer, Result, Summary};
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// What to do when an extracted file already exists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Overwrite {
    /// Ask the observer each time (`Observer::conflict`).
    #[default]
    Ask,
    Replace,
    Skip,
    /// Keep both: the new one gets a free name ("file 2.txt").
    Rename,
}

/// The answer to one conflict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conflict {
    Replace,
    Skip,
    Rename,
    Cancel,
}

#[derive(Clone, Debug)]
pub struct ExtractOptions {
    pub password: Option<String>,
    pub overwrite: Overwrite,
    /// Restore stored Unix permissions (rwx bits only; never set-id). Default true.
    pub restore_permissions: bool,
    /// Archives made on a Mac keep tags, comments, resource forks… in "._name" / "__MACOSX/"
    /// entries: put them back onto their files (as Archive Utility does) instead of extracting
    /// those entries as files. Default true.
    pub mac_extras: bool,
    /// Extract only these items (archive names; a folder includes everything in it). Empty = all.
    pub only: Vec<String>,
    /// Remove this folder prefix from names when writing ("Holiday/Day 1/x" -> "Day 1/x" with
    /// base "Holiday"): extracting from inside a folder of the archive, as in a file manager.
    pub base: Option<String>,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        ExtractOptions { password: None, overwrite: Overwrite::Ask, restore_permissions: true, mac_extras: true, only: Vec::new(), base: None }
    }
}

const BUF: usize = 1 << 20;

pub(crate) struct Sink {
    dest: PathBuf,
    opts: ExtractOptions,
    /// Test mode: read and verify everything, write nothing.
    dry: bool,
    pub(crate) summary: Summary,
    pub(crate) total: u64,
    done: u64,
    /// When set, progress is this counter (e.g. compressed bytes read) instead of bytes written.
    pub(crate) position: Option<Arc<AtomicU64>>,
    symlinks: Vec<(PathBuf, String)>,
    dir_times: Vec<(PathBuf, std::time::SystemTime)>,
    /// archive name -> where it was written (for hard links in tar, and Mac extras)
    written: std::collections::HashMap<String, PathBuf>,
    /// Mac extras held back until the end: (archive name of the file they belong to, AppleDouble data)
    apple_double: Vec<(String, Vec<u8>)>,
}

impl Sink {
    pub(crate) fn new(dest: &Path, opts: ExtractOptions, dry: bool) -> Result<Sink> {
        if !dry {
            fs::create_dir_all(dest).map_err(io_err(dest.display().to_string()))?;
        }
        let dest = if dry { dest.to_path_buf() } else { fs::canonicalize(dest).map_err(io_err(dest.display().to_string()))? };
        Ok(Sink {
            dest,
            opts,
            dry,
            summary: Summary::default(),
            total: 0,
            done: 0,
            position: None,
            symlinks: Vec::new(),
            dir_times: Vec::new(),
            written: Default::default(),
            apple_double: Vec::new(),
        })
    }

    fn report(&mut self, obs: &mut dyn Observer, name: &str) -> Result<()> {
        let done = self.position.as_ref().map_or(self.done, |p| p.load(Ordering::Relaxed));
        obs.progress(done, self.total, name);
        if obs.cancelled() {
            return Err(Error::Cancelled);
        }
        Ok(())
    }

    /// Is this item part of the selection (`only`)? Mac extras follow their files.
    pub(crate) fn wanted(&self, name: &str) -> bool {
        if self.opts.only.is_empty() {
            return true;
        }
        let n = name.trim_start_matches("./").trim_end_matches('/');
        let n = crate::macextras::owner_of(n).unwrap_or_else(|| n.to_string());
        self.opts.only.iter().any(|o| {
            let o = o.trim_end_matches('/');
            n == o || n.starts_with(&format!("{o}/"))
        })
    }

    /// Where an archive path goes, or None if it is unsafe (recorded in the summary).
    fn resolve(&mut self, name: &str) -> Option<PathBuf> {
        let stripped;
        let name = match &self.opts.base {
            Some(b) if !b.is_empty() => {
                let b = format!("{}/", b.trim_end_matches('/'));
                let n = name.trim_start_matches("./");
                let n = n.strip_prefix("__MACOSX/").map(|r| r.to_string()).unwrap_or_else(|| n.to_string());
                match n.strip_prefix(&b) {
                    Some(rest) => {
                        stripped = rest.to_string();
                        stripped.as_str()
                    }
                    None => name,
                }
            }
            _ => name,
        };
        // Archives made on Windows sometimes use '\' as separator.
        let name = if name.contains('\\') && !name.contains('/') { name.replace('\\', "/") } else { name.to_string() };
        if name.contains('\0') {
            self.summary.refused.push(name);
            return None;
        }
        let mut rel = PathBuf::new();
        for (i, c) in Path::new(&name).components().enumerate() {
            match c {
                Component::Normal(p) => {
                    // "C:" drive prefixes from Windows archives are dropped
                    if i == 0 && p.to_string_lossy().len() == 2 && p.to_string_lossy().ends_with(':') {
                        continue;
                    }
                    rel.push(p)
                }
                Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
                Component::ParentDir => {
                    self.summary.refused.push(name);
                    return None;
                }
            }
        }
        if rel.as_os_str().is_empty() {
            return None;
        }
        // Never write through a symlink that is inside the target folder.
        let mut p = self.dest.clone();
        let comps: Vec<_> = rel.components().collect();
        for c in &comps[..comps.len() - 1] {
            p.push(c);
            if fs::symlink_metadata(&p).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
                self.summary.refused.push(name);
                return None;
            }
        }
        Some(self.dest.join(rel))
    }

    pub(crate) fn dir(&mut self, e: &Entry, obs: &mut dyn Observer) -> Result<()> {
        self.report(obs, &e.name)?;
        if !self.wanted(&e.name) {
            return Ok(());
        }
        if self.opts.mac_extras && e.name.trim_start_matches("./").starts_with("__MACOSX") {
            return Ok(()); // only holds Mac extras, which go onto their files
        }
        if self.dry {
            self.summary.dirs += 1;
            return Ok(());
        }
        let Some(path) = self.resolve(&e.name) else { return Ok(()) };
        if fs::symlink_metadata(&path).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
            self.summary.refused.push(e.name.clone());
            return Ok(());
        }
        fs::create_dir_all(&path).map_err(io_err(path.display().to_string()))?;
        self.written.insert(e.name.trim_end_matches('/').to_string(), path.clone());
        if let Some(t) = e.modified {
            self.dir_times.push((path, t));
        }
        self.summary.dirs += 1;
        Ok(())
    }

    /// Decide the final path for a new file (conflicts). None = skip it.
    fn target(&mut self, e: &Entry, obs: &mut dyn Observer) -> Result<Option<PathBuf>> {
        let Some(path) = self.resolve(&e.name) else { return Ok(None) };
        if fs::symlink_metadata(&path).is_err() {
            return Ok(Some(path));
        }
        let choice = match self.opts.overwrite {
            Overwrite::Replace => Conflict::Replace,
            Overwrite::Skip => Conflict::Skip,
            Overwrite::Rename => Conflict::Rename,
            Overwrite::Ask => obs.conflict(&path, e),
        };
        Ok(match choice {
            Conflict::Cancel => return Err(Error::Cancelled),
            Conflict::Skip => {
                self.summary.skipped += 1;
                None
            }
            Conflict::Replace => {
                if fs::symlink_metadata(&path).map(|m| m.is_dir()).unwrap_or(false) {
                    self.summary.skipped += 1; // never replace a folder by a file
                    None
                } else {
                    Some(path)
                }
            }
            Conflict::Rename => Some(free_name(&path)),
        })
    }

    pub(crate) fn file(&mut self, e: &Entry, r: &mut dyn Read, obs: &mut dyn Observer) -> Result<()> {
        self.report(obs, &e.name)?;
        if !self.wanted(&e.name) {
            return self.copy(e, r, &mut std::io::sink(), obs); // read past it (streamed formats)
        }
        if self.opts.mac_extras && !self.dry {
            if let Some(owner) = crate::macextras::owner_of(&e.name) {
                if e.size <= crate::macextras::MAX_SIZE {
                    let mut data = Vec::with_capacity(e.size as usize);
                    let mut sink = std::io::Cursor::new(&mut data);
                    self.copy(e, r, &mut sink, obs)?;
                    self.apple_double.push((owner, data));
                    return Ok(());
                }
            }
        }
        if self.dry {
            return self.copy(e, r, &mut std::io::sink(), obs).map(|_| {
                self.summary.files += 1;
            });
        }
        let Some(path) = self.target(e, obs)? else {
            return self.copy(e, r, &mut std::io::sink(), obs); // drain (and still verify) it
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(io_err(parent.display().to_string()))?;
        }
        let tmp = crate::partial_name(&path);
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(io_err(tmp.display().to_string()))?;
        let res = self.copy(e, r, &mut f, obs).and_then(|_| f.flush().map_err(io_err(tmp.display().to_string())));
        drop(f);
        if let Err(err) = res {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        if self.opts.restore_permissions {
            if let Some(m) = e.mode {
                use std::os::unix::fs::PermissionsExt;
                let m = (m & 0o777) | 0o600; // keep it readable/writable by its owner
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(m));
            }
        }
        if let Some(t) = e.modified {
            set_mtime(&tmp, t);
        }
        fs::rename(&tmp, &path).map_err(io_err(path.display().to_string()))?;
        self.written.insert(e.name.trim_start_matches("./").to_string(), path);
        self.summary.files += 1;
        Ok(())
    }

    fn copy(&mut self, e: &Entry, r: &mut dyn Read, w: &mut dyn Write, obs: &mut dyn Observer) -> Result<()> {
        let mut buf = vec![0u8; BUF.min(e.size.max(4096) as usize)];
        loop {
            let n = match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(classify(err, &e.name)),
            };
            w.write_all(&buf[..n]).map_err(io_err(e.name.clone()))?;
            self.done += n as u64;
            self.summary.bytes += n as u64;
            self.report(obs, &e.name)?;
        }
        Ok(())
    }

    pub(crate) fn is_dry(&self) -> bool {
        self.dry
    }

    pub(crate) fn dest(&self) -> &Path {
        &self.dest
    }

    /// Test mode: count an item a helper has checked (RAR).
    pub(crate) fn count(&mut self, e: &Entry, obs: &mut dyn Observer) -> Result<()> {
        self.done += e.size;
        self.summary.bytes += e.size;
        if !e.is_dir {
            self.summary.files += 1;
        }
        self.report(obs, &e.name)
    }

    /// A file a helper has already written (`ready`, inside the destination): move it into place
    /// under the usual rules (safe path, conflicts, permissions, time).
    pub(crate) fn place(&mut self, e: &Entry, ready: &Path, obs: &mut dyn Observer) -> Result<()> {
        self.report(obs, &e.name)?;
        if !self.wanted(&e.name) {
            let _ = fs::remove_file(ready);
            return Ok(());
        }
        let Some(path) = self.target(e, obs)? else {
            let _ = fs::remove_file(ready);
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(io_err(parent.display().to_string()))?;
        }
        if self.opts.restore_permissions {
            if let Some(m) = e.mode {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(ready, fs::Permissions::from_mode((m & 0o777) | 0o600));
            }
        }
        if let Some(t) = e.modified {
            set_mtime(ready, t);
        }
        fs::rename(ready, &path).map_err(io_err(path.display().to_string()))?;
        self.written.insert(e.name.clone(), path);
        self.done += e.size;
        self.summary.bytes += e.size;
        self.summary.files += 1;
        self.report(obs, &e.name)
    }

    /// A symbolic link: created at the very end (so nothing is written through it).
    pub(crate) fn symlink(&mut self, e: &Entry, target: String, obs: &mut dyn Observer) -> Result<()> {
        self.report(obs, &e.name)?;
        if !self.wanted(&e.name) {
            return Ok(());
        }
        if self.dry {
            self.summary.files += 1;
            return Ok(());
        }
        if target.contains('\0') || target.is_empty() {
            self.summary.refused.push(e.name.clone());
            return Ok(());
        }
        let Some(path) = self.target(e, obs)? else { return Ok(()) };
        self.symlinks.push((path, target));
        Ok(())
    }

    /// A hard link to an item extracted earlier (tar).
    pub(crate) fn hardlink(&mut self, e: &Entry, target_name: &str, obs: &mut dyn Observer) -> Result<()> {
        self.report(obs, &e.name)?;
        if !self.wanted(&e.name) {
            return Ok(());
        }
        if self.dry {
            self.summary.files += 1;
            return Ok(());
        }
        let Some(src) = self.written.get(target_name.trim_start_matches("./")).cloned() else {
            self.summary.refused.push(e.name.clone());
            return Ok(());
        };
        let Some(path) = self.target(e, obs)? else { return Ok(()) };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(io_err(parent.display().to_string()))?;
        }
        let _ = fs::remove_file(&path);
        fs::hard_link(&src, &path).or_else(|_| fs::copy(&src, &path).map(|_| ())).map_err(io_err(path.display().to_string()))?;
        self.summary.files += 1;
        Ok(())
    }

    pub(crate) fn finish(mut self, obs: &mut dyn Observer) -> Result<Summary> {
        for (path, target) in std::mem::take(&mut self.symlinks) {
            match fs::symlink_metadata(&path) {
                // a real folder of that name was extracted meanwhile: keep it, skip the link
                Ok(m) if m.is_dir() => {
                    self.summary.refused.push(path.strip_prefix(&self.dest).unwrap_or(&path).display().to_string());
                    continue;
                }
                Ok(_) => {
                    let _ = fs::remove_file(&path);
                }
                Err(_) => {}
            }
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(io_err(parent.display().to_string()))?;
            }
            std::os::unix::fs::symlink(&target, &path).map_err(io_err(path.display().to_string()))?;
            self.summary.files += 1;
        }
        // Mac extras onto their files (before folder times: this can touch folders too).
        for (owner, data) in std::mem::take(&mut self.apple_double) {
            let target = match self.written.get(&owner).cloned() {
                Some(p) => Some(p),
                None => self.resolve(&owner).filter(|p| fs::symlink_metadata(p).is_ok()),
            };
            if let Some(p) = target {
                crate::macextras::apply(&p, &data);
            }
        }
        // Folder times last (writing into a folder changes its time), deepest first.
        self.dir_times.sort_by_key(|(p, _)| std::cmp::Reverse(p.components().count()));
        for (p, t) in &self.dir_times {
            set_mtime(p, *t);
        }
        let done = self.position.as_ref().map_or(self.done, |p| p.load(Ordering::Relaxed));
        obs.progress(done.max(self.total), self.total, "");
        Ok(self.summary)
    }
}

/// Set a file's or folder's modification time (best effort).
fn set_mtime(p: &Path, t: std::time::SystemTime) {
    if let Ok(f) = fs::File::open(p) {
        let _ = f.set_times(fs::FileTimes::new().set_modified(t));
    }
}

/// Turn an I/O error from a decoder into a clearer one.
pub(crate) fn classify(err: std::io::Error, name: &str) -> Error {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("password") {
        Error::Password { wrong: !lower.contains("required") }
    } else if lower.contains("checksum") || lower.contains("crc") || lower.contains("corrupt") || lower.contains("invalid") {
        Error::Format(format!("{name}: {msg}"))
    } else {
        Error::Io(err, name.to_string())
    }
}

/// "file.txt" -> "file 2.txt", "file 3.txt", … (first free name), like Finder.
pub(crate) fn free_name(p: &Path) -> PathBuf {
    let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = p.extension().map(|s| format!(".{}", s.to_string_lossy())).unwrap_or_default();
    let dir = p.parent().unwrap_or(Path::new("."));
    for n in 2.. {
        let cand = dir.join(format!("{stem} {n}{ext}"));
        if fs::symlink_metadata(&cand).is_err() {
            return cand;
        }
    }
    unreachable!()
}
