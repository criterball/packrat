// SPDX-License-Identifier: GPL-3.0-or-later
//! PackRat archive engine: detect, list, test, extract and create archives.
//! EXPERIMENTAL — use at your own risk; keep backups.
//!
//! Formats: ZIP and 7z (read/write, AES-256 passwords), tar (plain, .gz, .bz2, .xz, .zst) and
//! single-file .gz/.bz2/.xz/.zst. RAR is extracted through the separate `packrat-unrar` helper
//! (the unRAR licence is not GPL-compatible). RAR archives are never created.

pub mod checksum;
mod containers;
mod diskimg;
pub mod format;
mod lzw;
mod macextras;
mod rar;
mod safe;
mod sevenz;
mod streams;
mod tarf;
mod update;
mod volumes;
mod walk;
mod zipf;

pub use checksum::{checksum_file, checksums, Algo, FileSums};
pub use format::Format;
pub use safe::{Conflict, ExtractOptions, Overwrite};
pub use volumes::{first_volume, is_split, parse_size};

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
/// A piece of a split archive ("x.7z.002") stands for the whole archive.
pub fn detect(path: &Path) -> Result<Format> {
    format::detect(&first_volume(path))
}

/// The archive's name without its extension(s) and piece number ("Photos.tar.gz",
/// "Photos.7z.001" -> "Photos"); used for "Extract to name/".
pub fn stem(archive: &Path) -> Result<String> {
    Ok(detect(archive)?.stem(&volumes::logical_name(&first_volume(archive))))
}

fn split_rar(f: Format, archive: &Path) -> Result<()> {
    if f == Format::Rar && is_split(archive) {
        return Err(Error::Unsupported("RAR archives cut into .001 pieces (join the pieces first)".into()));
    }
    Ok(())
}

/// List the items of an archive.
pub fn list(archive: &Path, password: Option<&str>) -> Result<Vec<Entry>> {
    let archive = &first_volume(archive);
    let f = detect(archive)?;
    split_rar(f, archive)?;
    match f {
        Format::Zip => zipf::list(archive, password),
        Format::SevenZ => sevenz::list(archive, password),
        Format::Rar => rar::list(archive, password),
        f if f.is_tar() => tarf::list(archive, f),
        f if f.is_single_stream() => streams::list(archive, f),
        Format::Cpio => containers::list(|v| containers::cpio(&mut containers::open(archive)?, v)),
        Format::Ar => containers::list(|v| containers::ar(&mut containers::open(archive)?, v)),
        Format::Rpm => containers::list(|v| containers::rpm(containers::open(archive)?, v)),
        Format::Cab => containers::list(|v| containers::cab(archive, v)),
        Format::Lzh => containers::list(|v| containers::lzh(archive, v)),
        Format::DiskImage => containers::list(|v| diskimg::disk_image(archive, password, v)),
        Format::Pkg => containers::list(|v| diskimg::pkg(archive, v)),
        Format::Xar => containers::list(|v| diskimg::xar(archive, v)),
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
    let archive = &first_volume(archive);
    let f = detect(archive)?;
    split_rar(f, archive)?;
    match f {
        Format::Zip => zipf::extract(archive, password, sink, obs),
        Format::SevenZ => sevenz::extract(archive, password, sink, obs),
        Format::Rar => rar::extract(archive, password, sink, obs),
        f if f.is_tar() => tarf::extract(archive, f, sink, obs),
        f if f.is_single_stream() => streams::extract(archive, f, sink, obs),
        Format::Cpio => {
            let mut r = containers::counted(archive, sink)?;
            containers::extract(sink, obs, |v| containers::cpio(&mut r, v))
        }
        Format::Ar => {
            let mut r = containers::counted(archive, sink)?;
            containers::extract(sink, obs, |v| containers::ar(&mut r, v))
        }
        Format::Rpm => {
            let r = containers::counted(archive, sink)?;
            containers::extract(sink, obs, |v| containers::rpm(r, v))
        }
        f @ (Format::Cab | Format::Lzh | Format::DiskImage | Format::Pkg | Format::Xar) => {
            // sizes known up front (listing these is cheap, or the tree is unpacked anyway)
            let entries = list(archive, password)?;
            sink.total = entries.iter().map(|e| e.size).sum();
            match f {
                Format::Cab => containers::extract(sink, obs, |v| containers::cab(archive, v)),
                Format::Lzh => containers::extract(sink, obs, |v| containers::lzh(archive, v)),
                Format::DiskImage => containers::extract(sink, obs, |v| diskimg::disk_image(archive, password, v)),
                Format::Pkg => containers::extract(sink, obs, |v| diskimg::pkg(archive, v)),
                _ => containers::extract(sink, obs, |v| diskimg::xar(archive, v)),
            }
        }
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
    /// ZIP only: protect the password with the old ZipCrypto method instead of AES-256. Weak, but
    /// Windows' and macOS's built-in zip tools can open it (they cannot open AES-256).
    pub zip_crypto: bool,
    /// Leave out the Mac's .DS_Store, ._* and __MACOSX items (default true).
    pub skip_mac_junk: bool,
    /// Cut the archive into pieces of this many bytes ("name.7z.001", "name.7z.002", …).
    pub volume_size: Option<u64>,
    /// `add` only: put the new items into this folder of the archive ("Photos/2024").
    pub into: Option<String>,
}

impl Default for CreateOptions {
    fn default() -> Self {
        CreateOptions { format: Format::Zip, level: 5, password: None, encrypt_names: false, zip_crypto: false, skip_mac_junk: true, volume_size: None, into: None }
    }
}

/// Create `archive` from `inputs` (files and folders). Items are named relative to the folder that
/// holds the first input, as 7-Zip does. Written to a temporary file, renamed when complete.
/// Returns the files written (one, or the pieces "name.7z.001", … with `volume_size`).
pub fn create(archive: &Path, inputs: &[PathBuf], opts: &CreateOptions, obs: &mut dyn Observer) -> Result<Vec<PathBuf>> {
    if opts.format == Format::Rar {
        return Err(Error::Unsupported("creating RAR archives (licence: extract only)".into()));
    }
    if !opts.format.can_create() {
        return Err(Error::Unsupported(format!("creating {} files (PackRat extracts them only)", opts.format.name())));
    }
    if opts.password.is_some() && !matches!(opts.format, Format::Zip | Format::SevenZ) {
        return Err(Error::Unsupported(format!("passwords for {} (use ZIP or 7z)", opts.format.name())));
    }
    let items = walk::collect(inputs, opts.skip_mac_junk)?;
    write_archive(archive, &items, opts, obs)
}

/// Add `inputs` to the existing `archive` (its own format; `opts.format` and `volume_size` are
/// ignored). Items with the same name are replaced. Not for RAR, single-file streams or archives
/// cut into pieces.
pub fn add(archive: &Path, inputs: &[PathBuf], opts: &CreateOptions, obs: &mut dyn Observer) -> Result<Vec<PathBuf>> {
    update::add(archive, inputs, opts, obs)
}

/// "Extract to name/": into a new folder next to the archive, named after it ("name 2" when
/// taken). With `smart`, an archive that holds a single item (one folder or one file) gets no
/// extra folder around it: "Photos.zip" holding "Photos/…" gives "Photos/", not
/// "Photos/Photos/"; if "Photos" exists already, "Photos 2/" (as Archive Utility does). A single
/// file whose name is taken stays inside the new folder. Returns where the result is.
pub fn extract_to_folder(archive: &Path, smart: bool, opts: &ExtractOptions, obs: &mut dyn Observer) -> Result<(Summary, PathBuf)> {
    let archive = first_volume(archive);
    let parent = archive.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")).to_path_buf();
    let dest = free_path(&parent.join(stem(&archive)?));
    let s = extract(&archive, &dest, opts, obs)?;
    if !smart {
        return Ok((s, dest));
    }
    let kids: Vec<std::fs::DirEntry> = match std::fs::read_dir(&dest) {
        Ok(rd) => rd.flatten().collect(),
        Err(_) => return Ok((s, dest)),
    };
    if kids.len() != 1 {
        return Ok((s, dest));
    }
    let only = kids[0].path();
    let mut target = parent.join(kids[0].file_name());
    if target != dest && std::fs::symlink_metadata(&target).is_ok() {
        let only_is_dir = std::fs::symlink_metadata(&only).map(|m| m.is_dir()).unwrap_or(false);
        if !only_is_dir {
            return Ok((s, dest));
        }
        // "Photos 2", "Photos 3", … — our own new folder counts as free
        let base = target.to_string_lossy().into_owned();
        target = (2..).map(|n| PathBuf::from(format!("{base} {n}"))).find(|c| *c == dest || std::fs::symlink_metadata(c).is_err()).unwrap();
    }
    // via a temporary name: the target may be the folder itself ("Photos/Photos" -> "Photos")
    let tmp = free_path(&parent.join(format!(".packrat-move-{}", std::process::id())));
    if std::fs::rename(&only, &tmp).is_err() {
        return Ok((s, dest));
    }
    if std::fs::remove_dir(&dest).is_err() {
        let _ = std::fs::rename(&tmp, &only);
        return Ok((s, dest));
    }
    std::fs::rename(&tmp, &target).map_err(io_err(target.display().to_string()))?;
    Ok((s, target))
}

/// "name" -> "name 2", "name 3", … (first name not in use).
fn free_path(p: &Path) -> PathBuf {
    if std::fs::symlink_metadata(p).is_err() {
        return p.to_path_buf();
    }
    let base = p.to_string_lossy().into_owned();
    (2..).map(|n| PathBuf::from(format!("{base} {n}"))).find(|c| std::fs::symlink_metadata(c).is_err()).unwrap()
}

/// Write `items` as a new archive (temporary file, then renamed or cut into pieces).
/// Returns the files written.
fn write_archive(archive: &Path, items: &[walk::Item], opts: &CreateOptions, obs: &mut dyn Observer) -> Result<Vec<PathBuf>> {
    if opts.volume_size.is_some() {
        volumes::check_free(archive)?;
    }
    if opts.format.is_single_stream() && (items.len() != 1 || items[0].is_dir) {
        return Err(Error::Unsupported(format!("{} holds exactly one file (use a tar.{} for more)", opts.format.name(), opts.format.extension())));
    }
    let tmp = partial_name(archive);
    let r = match opts.format {
        Format::Zip => zipf::create(&tmp, items, opts, obs),
        Format::SevenZ => sevenz::create(&tmp, items, opts, obs),
        f if f.is_tar() => tarf::create(&tmp, items, f, opts, obs),
        f if f.is_single_stream() => streams::create(&tmp, &items[0], f, opts, obs),
        f => Err(Error::Unsupported(format!("creating {} archives", f.name()))),
    };
    let r = r.and_then(|()| match opts.volume_size {
        Some(size) => volumes::split(&tmp, archive, size),
        None => std::fs::rename(&tmp, archive).map(|()| vec![archive.to_path_buf()]).map_err(io_err(archive.display().to_string())),
    });
    match r {
        Ok(v) => Ok(v),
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
