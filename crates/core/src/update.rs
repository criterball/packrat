// SPDX-License-Identifier: GPL-3.0-or-later
//! Adding files to an existing archive (7-Zip's "a" on an archive that exists): items with the
//! same name are replaced, everything else is kept. The archive is rebuilt in a temporary file
//! and only replaces the old one when complete, so a failure or Cancel leaves it untouched.
//!
//! ZIP: old items are copied as they are (no recompression; encrypted ones stay encrypted).
//! 7z and tar: old items are unpacked into a hidden temporary folder next to the archive and
//! packed again together with the new ones (needs the password of an encrypted 7z).

use crate::walk::{self, Item};
use crate::{io_err, CreateOptions, Error, ExtractOptions, Format, Observer, Overwrite, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// The name used to match old and new items ("./a/b/" -> "a/b").
pub(crate) fn key(name: &str) -> &str {
    name.trim_start_matches("./").trim_end_matches('/')
}

pub(crate) fn add(archive: &Path, inputs: &[PathBuf], opts: &CreateOptions, obs: &mut dyn Observer) -> Result<Vec<PathBuf>> {
    if crate::is_split(archive) || crate::first_volume(archive) != archive {
        return Err(Error::Unsupported("adding files to an archive cut into pieces".into()));
    }
    let format = crate::detect(archive)?;
    match format {
        Format::Rar => return Err(Error::Unsupported("changing RAR archives (licence: extract only)".into())),
        f if !f.can_create() => return Err(Error::Unsupported(format!("changing {} archives (PackRat extracts them only)", f.name()))),
        f if f.is_single_stream() => {
            return Err(Error::Unsupported(format!("{} holds exactly one file (use a tar.{} for more)", f.name(), f.extension())))
        }
        _ => {}
    }
    if opts.password.is_some() && !matches!(format, Format::Zip | Format::SevenZ) {
        return Err(Error::Unsupported(format!("passwords for {} (use ZIP or 7z)", format.name())));
    }
    let opts = CreateOptions { format, volume_size: None, ..opts.clone() };
    let mut new = walk::collect(inputs, opts.skip_mac_junk)?;
    if let Some(folder) = opts.into.as_deref().map(key).filter(|f| !f.is_empty()) {
        if folder.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
            return Err(Error::Unsupported(format!("folder name \"{folder}\"")));
        }
        for it in &mut new {
            it.name = format!("{folder}/{}", it.name);
        }
    }
    let replaced: HashSet<String> = new.iter().map(|i| i.name.clone()).collect();

    if format == Format::Zip {
        let tmp = crate::partial_name(archive);
        let r = crate::zipf::update(archive, &tmp, &new, &replaced, &opts, obs)
            .and_then(|()| std::fs::rename(&tmp, archive).map_err(io_err(archive.display().to_string())));
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        return r.map(|()| vec![archive.to_path_buf()]);
    }

    let stage = staging_dir(archive)?;
    let r = (|| {
        let x = ExtractOptions { password: opts.password.clone(), overwrite: Overwrite::Replace, mac_extras: false, ..Default::default() };
        crate::extract(archive, &stage, &x, obs)?;
        let mut tops: Vec<PathBuf> = std::fs::read_dir(&stage).map_err(io_err(stage.display().to_string()))?.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        tops.sort();
        let old: Vec<Item> = walk::collect(&tops, false)?.into_iter().filter(|i| !replaced.contains(key(&i.name))).collect();
        let mut all = old;
        all.extend(new.iter().cloned());
        crate::write_archive(archive, &all, &opts, obs)
    })();
    remove_tree(&stage);
    r
}

/// ".packrat-update-<pid>-<n>" next to the archive (same disk, so nothing is copied across disks).
fn staging_dir(archive: &Path) -> Result<PathBuf> {
    let parent = archive.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    for n in 0.. {
        let d = parent.join(format!(".packrat-update-{}-{n}", std::process::id()));
        match std::fs::create_dir(&d) {
            Ok(()) => return Ok(d),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(Error::Io(e, parent.display().to_string())),
        }
    }
    unreachable!()
}

/// Delete a temporary tree, first making its folders writable (restored modes may forbid it).
pub(crate) fn remove_tree(d: &Path) {
    fn open_up(p: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let Ok(m) = std::fs::symlink_metadata(p) else { return };
        if m.is_dir() {
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
            if let Ok(rd) = std::fs::read_dir(p) {
                for e in rd.flatten() {
                    open_up(&e.path());
                }
            }
        }
    }
    open_up(d);
    let _ = std::fs::remove_dir_all(d);
}
