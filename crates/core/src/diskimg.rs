// SPDX-License-Identifier: GPL-3.0-or-later
//! Extract-only, through macOS's own tools (so everything macOS supports works):
//! - disk images (.dmg, .iso, .cdr, .sparseimage, …): `hdiutil attach -readonly -nobrowse`
//!   into a private folder, read the files, `hdiutil detach` (always, also after errors);
//! - installer packages (.pkg, .mpkg) and xar files: `pkgutil --expand-full` / `xar -x` into a
//!   private temporary folder.
//! The files then go through the same safe extractor as every other format. Mac bookkeeping
//! folders of a volume (.fseventsd, .Trashes, .Spotlight-V100, .DS_Store) are left out.

use crate::containers::{Kind, Visit};
use crate::walk;
use crate::{io_err, Entry, Error, Result};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// A private, empty temporary folder, deleted when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Result<TempDir> {
        let base = std::env::temp_dir();
        for n in 0.. {
            let d = base.join(format!("packrat-{tag}-{}-{n}", std::process::id()));
            match std::fs::create_dir(&d) {
                Ok(()) => return Ok(TempDir(d)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(Error::Io(e, base.display().to_string())),
            }
        }
        unreachable!()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        crate::update::remove_tree(&self.0);
    }
}

/// Attached disk image; detached when dropped.
struct Attached {
    device: String,
    mounts: Vec<PathBuf>,
}

impl Drop for Attached {
    fn drop(&mut self) {
        for _ in 0..3 {
            let ok = Command::new("/usr/bin/hdiutil").args(["detach", &self.device, "-quiet"]).status().map(|s| s.success()).unwrap_or(false);
            if ok {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        let _ = Command::new("/usr/bin/hdiutil").args(["detach", &self.device, "-force", "-quiet"]).status();
    }
}

fn is_encrypted(path: &Path) -> bool {
    Command::new("/usr/bin/hdiutil")
        .args(["isencrypted"])
        .arg(path)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("encrypted: YES"))
        .unwrap_or(false)
}

/// The mount points and the whole-disk device from `hdiutil attach -plist` output.
fn parse_attach(plist: &[u8]) -> (Option<String>, Vec<PathBuf>) {
    let text = String::from_utf8_lossy(plist);
    let mut device = None;
    let mut mounts = Vec::new();
    let mut key = String::new();
    for line in text.lines().map(str::trim) {
        if let Some(k) = line.strip_prefix("<key>").and_then(|l| l.strip_suffix("</key>")) {
            key = k.to_string();
        } else if let Some(v) = line.strip_prefix("<string>").and_then(|l| l.strip_suffix("</string>")) {
            let v = v.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">");
            match key.as_str() {
                "dev-entry" if device.as_ref().is_none_or(|d: &String| v.len() < d.len()) => device = Some(v),
                "mount-point" => mounts.push(PathBuf::from(v)),
                _ => {}
            }
        }
    }
    (device, mounts)
}

fn attach(path: &Path, password: Option<&str>, root: &Path) -> Result<Attached> {
    let encrypted = is_encrypted(path);
    if encrypted && password.is_none() {
        return Err(Error::Password { wrong: false });
    }
    let mut cmd = Command::new("/usr/bin/hdiutil");
    cmd.args(["attach", "-readonly", "-nobrowse", "-noautoopen", "-noverify", "-owners", "off", "-plist", "-mountroot"])
        .arg(root)
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if encrypted {
        cmd.arg("-stdinpass");
    }
    let mut child = cmd.spawn().map_err(io_err("starting hdiutil"))?;
    if let Some(mut si) = child.stdin.take() {
        // the password, or "Y" to a licence agreement some disk images show first
        let _ = match password.filter(|_| encrypted) {
            Some(p) => si.write_all(p.as_bytes()),
            None => si.write_all(b"Y\n"),
        };
    }
    let out = child.wait_with_output().map_err(io_err("hdiutil"))?;
    let (device, mounts) = parse_attach(&out.stdout);
    if let Some(device) = device {
        let a = Attached { device, mounts };
        if out.status.success() && !a.mounts.is_empty() {
            return Ok(a);
        }
        drop(a);
    }
    let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if encrypted {
        return Err(Error::Password { wrong: true });
    }
    if msg.contains("no mountable file systems") {
        return Err(Error::Unsupported("this disk image has no file system macOS can read (for example a Windows or Linux disk)".into()));
    }
    Err(Error::Format(format!("macOS could not open this disk image ({msg})")))
}

/// Run a tool that unpacks into `out` (which must not exist yet).
fn unpack(tool: &str, args: &[&std::ffi::OsStr]) -> Result<()> {
    let out = Command::new(tool).args(args).stdin(Stdio::null()).output().map_err(io_err(format!("starting {tool}")))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(Error::Format(format!("{} could not unpack it ({msg})", Path::new(tool).file_name().unwrap().to_string_lossy())));
    }
    Ok(())
}

/// Hand every item under the roots to the visitor. With one root its contents are the top level;
/// with several (a disk image with several volumes) each root is a top-level folder.
fn walk_roots(roots: &[PathBuf], visit: &mut Visit) -> Result<()> {
    let inputs: Vec<PathBuf> = if roots.len() == 1 {
        let mut kids: Vec<PathBuf> = std::fs::read_dir(&roots[0]).map_err(io_err(roots[0].display().to_string()))?.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        kids.sort();
        kids
    } else {
        roots.to_vec()
    };
    // unreadable system folders of a volume (.fseventsd, .Trashes, …) are skipped as Mac junk
    let items = walk::collect(&inputs, true)?;
    for it in items {
        let e = Entry {
            name: it.name.clone(),
            is_dir: it.is_dir,
            is_symlink: it.symlink.is_some(),
            size: it.size,
            packed: 0,
            modified: Some(it.modified),
            encrypted: false,
            mode: Some(it.mode),
        };
        if it.is_dir {
            visit(e, Kind::Dir, &mut std::io::empty())?;
        } else if let Some(t) = it.symlink {
            visit(e, Kind::Symlink(t), &mut std::io::empty())?;
        } else {
            let mut f = Lazy { path: it.path, file: None };
            visit(e, Kind::File, &mut f)?;
        }
    }
    Ok(())
}

/// Opens the file only when it is read (listing never opens anything).
struct Lazy {
    path: PathBuf,
    file: Option<std::fs::File>,
}

impl Read for Lazy {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.file.is_none() {
            self.file = Some(std::fs::File::open(&self.path)?);
        }
        self.file.as_mut().unwrap().read(buf)
    }
}

pub(crate) fn disk_image(path: &Path, password: Option<&str>, visit: &mut Visit) -> Result<()> {
    let tmp = TempDir::new("mount")?;
    let a = attach(path, password, &tmp.0)?;
    let r = walk_roots(&a.mounts, visit);
    drop(a);
    r
}

/// Installer packages: everything inside, with the Payload and Scripts unpacked as folders.
pub(crate) fn pkg(path: &Path, visit: &mut Visit) -> Result<()> {
    let tmp = TempDir::new("pkg")?;
    let out = tmp.0.join("x");
    unpack("/usr/sbin/pkgutil", &["--expand-full".as_ref(), path.as_os_str(), out.as_os_str()])?;
    walk_roots(&[out], visit)
}

/// Plain xar archives (pkgutil handles only installer packages).
pub(crate) fn xar(path: &Path, visit: &mut Visit) -> Result<()> {
    let tmp = TempDir::new("xar")?;
    let out = tmp.0.join("x");
    std::fs::create_dir(&out).map_err(io_err(out.display().to_string()))?;
    unpack("/usr/bin/xar", &["-xf".as_ref(), path.as_os_str(), "-C".as_ref(), out.as_os_str()])?;
    walk_roots(&[out], visit)
}
