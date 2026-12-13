// SPDX-License-Identifier: GPL-3.0-or-later
//! PackRat archive engine: detect, list, test, extract and create archives.
//! EXPERIMENTAL — use at your own risk; keep backups.
//!
//! Formats: ZIP and 7z (read/write, AES-256 passwords), tar (plain, .gz, .bz2, .xz, .zst) and
//! single-file .gz/.bz2/.xz/.zst. RAR is extracted through the separate `packrat-unrar` helper
//! (the unRAR licence is not GPL-compatible). RAR archives are never created.

pub mod format;
mod macextras;
mod rar;
mod safe;
mod sevenz;
mod streams;
mod tarf;
mod walk;
mod zipf;

pub use format::Format;
pub use safe::{Conflict, ExtractOptions, Overwrite};

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error, String),
    /// The archive is damaged or not what its name says.
    Format(String),
    /// A password is needed (none given) or the one given is wrong.
    Password { wrong: bool },
    Cancelled,
    Unsupported(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e, ctx) if ctx.is_empty() => write!(f, "{e}"),
            Error::Io(e, ctx) => write!(f, "{ctx}: {e}"),
            Error::Format(m) => write!(f, "damaged or unknown archive: {m}"),
            Error::Password { wrong: false } => write!(f, "this archive needs a password"),
            Error::Password { wrong: true } => write!(f, "wrong password"),
            Error::Cancelled => write!(f, "cancelled"),
            Error::Unsupported(m) => write!(f, "not supported: {m}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn io_err(ctx: impl Into<String>) -> impl FnOnce(std::io::Error) -> Error {
    let ctx = ctx.into();
    move |e| Error::Io(e, ctx)
}

/// One item in an archive.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// Path inside the archive, '/'-separated.
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    /// Compressed size, when the format tells (0 otherwise).
    pub packed: u64,
    pub modified: Option<SystemTime>,
    pub encrypted: bool,
    /// Unix permission bits, when stored.
    pub mode: Option<u32>,
}

/// Progress, cancellation and questions while working. All methods have harmless defaults.
pub trait Observer {
    /// `done` of `total` bytes (uncompressed) processed; `name` = current item.
    fn progress(&mut self, _done: u64, _total: u64, _name: &str) {}
    /// Checked often; return true to stop (the operation then fails with `Error::Cancelled`).
    fn cancelled(&mut self) -> bool {
        false
    }
    /// A file to extract already exists (only asked with `Overwrite::Ask`).
    fn conflict(&mut self, _existing: &Path, _incoming: &Entry) -> Conflict {
        Conflict::Rename
    }
}

/// An observer that does nothing (no progress, never cancels, renames on conflicts).
pub struct Quiet;
impl Observer for Quiet {}

/// Which archive format a path is (by content, then by name).
pub fn detect(path: &Path) -> Result<Format> {
    format::detect(path)
}

/// List the items of an archive.
pub fn list(archive: &Path, password: Option<&str>) -> Result<Vec<Entry>> {
    match detect(archive)? {
        Format::Zip => zipf::list(archive, password),
        Format::SevenZ => sevenz::list(archive, password),
        Format::Rar => rar::list(archive, password),
        f if f.is_tar() => tarf::list(archive, f),
        f if f.is_single_stream() => streams::list(archive, f),
        f => Err(Error::Unsupported(format!("{} archives", f.name()))),
    }
}

/// What an extraction did.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Summary {
    pub files: u64,
    pub dirs: u64,
    pub bytes: u64,
    pub skipped: u64,
    /// Items whose stored path was unsafe (absolute, "..", …) and was therefore not extracted.
    pub refused: Vec<String>,
}

/// Extract `archive` into folder `dest` (created if missing).
pub fn extract(archive: &Path, dest: &Path, opts: &ExtractOptions, obs: &mut dyn Observer) -> Result<Summary> {
    let mut sink = safe::Sink::new(dest, opts.clone(), false)?;
    run_extract(archive, opts.password.as_deref(), &mut sink, obs)?;
    sink.finish(obs)
}

/// Check that every item decompresses correctly (and its checksum matches); nothing is written.
pub fn test(archive: &Path, password: Option<&str>, obs: &mut dyn Observer) -> Result<Summary> {
    let opts = ExtractOptions { password: password.map(str::to_string), ..Default::default() };
    let mut sink = safe::Sink::new(Path::new("/"), opts, true)?;
    run_extract(archive, password, &mut sink, obs)?;
    sink.finish(obs)
}

fn run_extract(archive: &Path, password: Option<&str>, sink: &mut safe::Sink, obs: &mut dyn Observer) -> Result<()> {
    match detect(archive)? {
        Format::Zip => zipf::extract(archive, password, sink, obs),
        Format::SevenZ => sevenz::extract(archive, password, sink, obs),
        Format::Rar => rar::extract(archive, password, sink, obs),
        f if f.is_tar() => tarf::extract(archive, f, sink, obs),
        f if f.is_single_stream() => streams::extract(archive, f, sink, obs),
        f => Err(Error::Unsupported(format!("{} archives", f.name()))),
    }
}

/// How to build a new archive.
#[derive(Clone, Debug)]
pub struct CreateOptions {
    pub format: Format,
    /// 0 (store) … 9 (ultra), as in 7-Zip; 5 = normal.
    pub level: u32,
    pub password: Option<String>,
    /// 7z only: also hide the file names (needs the password to list).
    pub encrypt_names: bool,
    /// Leave out the Mac's .DS_Store, ._* and __MACOSX items (default true).
    pub skip_mac_junk: bool,
}

impl Default for CreateOptions {
    fn default() -> Self {
        CreateOptions { format: Format::Zip, level: 5, password: None, encrypt_names: false, skip_mac_junk: true }
    }
}

/// Create `archive` from `inputs` (files and folders). Items are named relative to the folder that
/// holds the first input, as 7-Zip does. Written to a temporary file, renamed when complete.
pub fn create(archive: &Path, inputs: &[PathBuf], opts: &CreateOptions, obs: &mut dyn Observer) -> Result<()> {
    if opts.format == Format::Rar {
        return Err(Error::Unsupported("creating RAR archives (licence: extract only)".into()));
    }
    if opts.password.is_some() && !matches!(opts.format, Format::Zip | Format::SevenZ) {
        return Err(Error::Unsupported(format!("passwords for {} (use ZIP or 7z)", opts.format.name())));
    }
    let items = walk::collect(inputs, opts.skip_mac_junk)?;
    if opts.format.is_single_stream() && (items.len() != 1 || items[0].is_dir) {
        return Err(Error::Unsupported(format!("{} holds exactly one file (use a tar.{} for more)", opts.format.name(), opts.format.extension())));
    }
    let tmp = partial_name(archive);
    let r = match opts.format {
        Format::Zip => zipf::create(&tmp, &items, opts, obs),
        Format::SevenZ => sevenz::create(&tmp, &items, opts, obs),
        f if f.is_tar() => tarf::create(&tmp, &items, f, opts, obs),
        f if f.is_single_stream() => streams::create(&tmp, &items[0], f, opts, obs),
        f => Err(Error::Unsupported(format!("creating {} archives", f.name()))),
    };
    match r {
        Ok(()) => std::fs::rename(&tmp, archive).map_err(io_err(archive.display().to_string())),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// "name.zip" -> "name.zip.packrat-partial" (in the same folder).
pub(crate) fn partial_name(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".packrat-partial");
    PathBuf::from(s)
}
