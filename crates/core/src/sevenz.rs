// SPDX-License-Identifier: GPL-3.0-or-later
//! 7z archives (the `sevenz-rust2` crate, Apache-2.0): LZMA2 (or Copy for level 0), AES-256.
//! Unix modes and symlinks use the p7zip convention: Windows attribute bit 0x8000 plus the mode
//! in the upper 16 bits; a symlink's data is its target.

use crate::safe::Sink;
use crate::walk::Item;
use crate::{io_err, CreateOptions, Entry, Error, Observer, Result};
use sevenz_rust2::encoder_options::{AesEncoderOptions, Lzma2Options};
use sevenz_rust2::{ArchiveEntry, ArchiveReader, ArchiveWriter, EncoderConfiguration, EncoderMethod, NtTime, Password};
use std::path::Path;

const UNIX_EXT: u32 = 0x8000;
const S_IFMT: u32 = 0o170000;
const S_IFLNK: u32 = 0o120000;

fn serr(e: sevenz_rust2::Error, ctx: &str) -> Error {
    use sevenz_rust2::Error as E;
    match e {
        E::PasswordRequired => Error::Password { wrong: false },
        E::MaybeBadPassword(_) => Error::Password { wrong: true },
        E::Io(io, _) | E::FileOpen(io, _) => crate::safe::classify(io, ctx),
        E::UnsupportedCompressionMethod(m) => Error::Unsupported(format!("7z method {m}")),
        other => Error::Format(format!("{ctx}: {other}")),
    }
}

fn pw(p: Option<&str>) -> Password {
    p.map(Password::from).unwrap_or_else(Password::empty)
}

fn entry_of(f: &ArchiveEntry) -> Entry {
    let unix = (f.has_windows_attributes && f.windows_attributes & UNIX_EXT != 0).then(|| f.windows_attributes >> 16);
    Entry {
        name: f.name().to_string(),
        is_dir: f.is_directory(),
        is_symlink: unix.is_some_and(|m| m & S_IFMT == S_IFLNK),
        size: f.size(),
        packed: f.compressed_size,
        modified: f.has_last_modified_date.then(|| f.last_modified_date().into()),
        encrypted: false,
        mode: unix.map(|m| m & 0o7777),
    }
}

/// The archive's bytes; for a self-extracting program (.exe) only the 7z part after the program.
fn source(path: &Path) -> Result<Box<dyn crate::volumes::ReadSeek>> {
    use std::io::Seek;
    let mut r = crate::volumes::open(path)?;
    Ok(match crate::containers::sevenz_offset(path) {
        Some(base) if base > 0 => {
            r.seek(std::io::SeekFrom::Start(base)).map_err(io_err(path.display().to_string()))?;
            Box::new(crate::containers::Offset { inner: r, base })
        }
        _ => r,
    })
}

pub(crate) fn list(path: &Path, password: Option<&str>) -> Result<Vec<Entry>> {
    let r = ArchiveReader::new(source(path)?, pw(password)).map_err(|e| serr(e, &path.display().to_string()))?;
    Ok(r.archive().files.iter().filter(|f| !f.is_anti_item).map(entry_of).collect())
}

/// With a password given, data that does not decode means the password is wrong (7-Zip: "Wrong
/// password?"). Errors writing to disk stay what they are.
fn wrong_password(e: Error, password: Option<&str>) -> Error {
    use std::io::ErrorKind::{InvalidData, UnexpectedEof};
    match e {
        Error::Format(_) if password.is_some() => Error::Password { wrong: true },
        Error::Io(io, _) if password.is_some() && matches!(io.kind(), UnexpectedEof | InvalidData) => Error::Password { wrong: true },
        other => other,
    }
}

pub(crate) fn extract(path: &Path, password: Option<&str>, sink: &mut Sink, obs: &mut dyn Observer) -> Result<()> {
    let mut r = ArchiveReader::new(source(path)?, pw(password)).map_err(|e| serr(e, &path.display().to_string()))?;
    sink.total = r.archive().files.iter().map(|f| f.size()).sum();
    let mut failure: Option<Error> = None;
    let res = r.for_each_entries(|f, rd| {
        if f.is_anti_item {
            return Ok(true);
        }
        let e = entry_of(f);
        let step = if e.is_dir {
            sink.dir(&e, obs)
        } else if e.is_symlink {
            let mut t = String::new();
            match std::io::Read::read_to_string(rd, &mut t) {
                Ok(_) => sink.symlink(&e, t, obs),
                Err(err) => Err(crate::safe::classify(err, &e.name)),
            }
        } else {
            sink.file(&e, rd, obs)
        };
        match step {
            Ok(()) => Ok(true),
            Err(err) => {
                failure = Some(err);
                Err(sevenz_rust2::Error::Other("stopped by PackRat".into()))
            }
        }
    });
    if let Some(f) = failure {
        // With a password given, data that does not decode means the password is wrong (7-Zip:
        // "Wrong password?"); errors writing to disk stay what they are.
        return Err(wrong_password(f, password));
    }
    res.map_err(|e| wrong_password(serr(e, &path.display().to_string()), password))
}

/// Progress shared by the readers of one solid block.
struct Shared<'o> {
    obs: &'o mut dyn Observer,
    done: u64,
    total: u64,
    cancelled: bool,
}

/// Opens its file only when the encoder reaches it (a solid block may hold thousands of files).
struct LazyFile<'a, 'o> {
    path: std::path::PathBuf,
    name: String,
    file: Option<std::fs::File>,
    shared: &'a std::cell::RefCell<Shared<'o>>,
}

impl std::io::Read for LazyFile<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.file.is_none() {
            self.file = Some(std::fs::File::open(&self.path)?);
        }
        let n = self.file.as_mut().unwrap().read(buf)?;
        let mut s = self.shared.borrow_mut();
        s.done += n as u64;
        let (done, total) = (s.done, s.total);
        s.obs.progress(done, total, &self.name);
        if s.obs.cancelled() {
            s.cancelled = true;
            return Err(std::io::Error::other("packrat: cancelled"));
        }
        if n == 0 {
            self.file = None; // finished: close it
        }
        Ok(n)
    }
}

/// Files go into solid blocks of up to this many bytes (7-Zip uses large solid blocks too).
const SOLID_BLOCK: u64 = 1 << 30;

fn entry_for(it: &Item) -> ArchiveEntry {
    let mut e = if it.is_dir { ArchiveEntry::new_directory(&it.name) } else { ArchiveEntry::new_file(&it.name) };
    if let Ok(t) = NtTime::try_from(it.modified) {
        e.last_modified_date = t;
        e.has_last_modified_date = true;
    }
    let kind = if it.is_dir { 0o040000 } else if it.symlink.is_some() { S_IFLNK } else { 0o100000 };
    e.windows_attributes = UNIX_EXT | ((kind | it.mode) << 16) | if it.is_dir { 0x10 } else { 0x20 };
    e.has_windows_attributes = true;
    e
}

pub(crate) fn create(tmp: &Path, items: &[Item], opts: &CreateOptions, obs: &mut dyn Observer) -> Result<()> {
    let mut w = ArchiveWriter::create(tmp).map_err(|e| serr(e, &tmp.display().to_string()))?;
    let mut methods: Vec<EncoderConfiguration> = Vec::new();
    if let Some(p) = &opts.password {
        methods.push(AesEncoderOptions::new(Password::from(p.as_str())).into());
    }
    methods.push(if opts.level == 0 { EncoderMethod::COPY.into() } else { Lzma2Options::from_level(opts.level.clamp(1, 9)).into() });
    w.set_content_methods(methods);
    w.set_encrypt_header(opts.password.is_some() && opts.encrypt_names);
    // Folders, empty files and links: stored on their own.
    for it in items.iter().filter(|i| i.is_dir || i.size == 0 || i.symlink.is_some()) {
        let res = match &it.symlink {
            Some(t) => w.push_archive_entry(entry_for(it), Some(t.as_bytes())),
            None => w.push_archive_entry::<&[u8]>(entry_for(it), None),
        };
        res.map_err(|e| serr(e, &it.name))?;
    }
    // Files with data: solid blocks.
    let files: Vec<&Item> = items.iter().filter(|i| !i.is_dir && i.size > 0 && i.symlink.is_none()).collect();
    let shared = std::cell::RefCell::new(Shared { obs, done: 0, total: files.iter().map(|i| i.size).sum(), cancelled: false });
    let mut start = 0;
    while start < files.len() {
        let mut end = start;
        let mut bytes = 0u64;
        while end < files.len() && (end == start || bytes + files[end].size <= SOLID_BLOCK) {
            bytes += files[end].size;
            end += 1;
        }
        let entries: Vec<ArchiveEntry> = files[start..end].iter().map(|i| entry_for(i)).collect();
        let readers: Vec<sevenz_rust2::SourceReader<LazyFile>> = files[start..end]
            .iter()
            .map(|i| LazyFile { path: i.path.clone(), name: i.name.clone(), file: None, shared: &shared }.into())
            .collect();
        let res = w.push_archive_entries(entries, readers);
        if shared.borrow().cancelled {
            return Err(Error::Cancelled);
        }
        res.map_err(|e| serr(e, &files[start].name))?;
        start = end;
    }
    w.finish().map_err(io_err("finishing the archive"))?;
    Ok(())
}
