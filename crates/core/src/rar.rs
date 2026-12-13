// SPDX-License-Identifier: GPL-3.0-or-later
//! RAR (extract only) through the separate `packrat-unrar` helper program. The unRAR code's
//! licence is not GPL-compatible, so it lives in its own program and PackRat only talks to it.
//! The helper writes item i to "<work>/<i>"; PackRat moves it to its real place with the same
//! safety rules and questions as every other format.

use crate::safe::Sink;
use crate::{io_err, walk, Entry, Error, Observer, Result};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::SystemTime;

/// Where the helper is: $PACKRAT_UNRAR, next to this program, or one folder up (tests).
fn helper() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os("PACKRAT_UNRAR") {
        return Ok(PathBuf::from(p));
    }
    let exe = std::env::current_exe().map_err(io_err("finding the RAR helper"))?;
    for dir in exe.ancestors().skip(1).take(2) {
        let c = dir.join("packrat-unrar");
        if c.is_file() {
            return Ok(c);
        }
    }
    Err(Error::Unsupported("RAR archives (the RAR helper \"packrat-unrar\" is missing)".into()))
}

fn dos_time(t: u32) -> Option<SystemTime> {
    let (date, time) = ((t >> 16) as u16, t as u16);
    walk::from_local(1980 + (date >> 9) as i32, ((date >> 5) & 15) as u32, (date & 31) as u32, (time >> 11) as u32, ((time >> 5) & 63) as u32, ((time & 31) * 2) as u32)
}

fn entry_of(v: &serde_json::Value) -> Entry {
    let attr = v["attr"].as_u64().unwrap_or(0) as u32;
    // RAR 5 made on Unix stores the mode; Windows archives store DOS attributes (< 0x10000)
    let mode = (attr & 0o170000 != 0).then_some(attr & 0o7777);
    Entry {
        name: v["name"].as_str().unwrap_or("").to_string(),
        is_dir: v["dir"].as_bool().unwrap_or(false),
        is_symlink: false,
        size: v["size"].as_u64().unwrap_or(0),
        packed: 0,
        modified: v["dostime"].as_u64().and_then(|t| dos_time(t as u32)),
        encrypted: v["encrypted"].as_bool().unwrap_or(false),
        mode,
    }
}

fn err_of(v: &serde_json::Value) -> Error {
    let msg = v["message"].as_str().unwrap_or("RAR error").to_string();
    match v["kind"].as_str() {
        Some("password_needed") => Error::Password { wrong: false },
        Some("wrong_password") => Error::Password { wrong: true },
        Some("damaged") => Error::Format(msg),
        _ => Error::Io(std::io::Error::other(msg), "RAR".into()),
    }
}

/// Run the helper; `each` gets every JSON line (and may stop it by returning an error).
fn run(args: &[&std::ffi::OsStr], password: Option<&str>, each: impl FnMut(&serde_json::Value) -> Result<()>) -> Result<()> {
    // Older RAR files cannot check a password up front: a wrong one shows as bad data
    // (7-Zip: "CRC failed in encrypted file. Wrong password?").
    run_raw(args, password, each).map_err(|e| match e {
        Error::Format(_) if password.is_some() => Error::Password { wrong: true },
        other => other,
    })
}

fn run_raw(args: &[&std::ffi::OsStr], password: Option<&str>, mut each: impl FnMut(&serde_json::Value) -> Result<()>) -> Result<()> {
    let mut cmd = Command::new(helper()?);
    cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    if password.is_some() {
        cmd.arg("--password-stdin");
    }
    let mut child = cmd.spawn().map_err(io_err("starting the RAR helper"))?;
    if let (Some(p), Some(mut si)) = (password, child.stdin.take()) {
        let _ = writeln!(si, "{p}");
    }
    let out = BufReader::new(child.stdout.take().unwrap());
    let mut failure = None;
    for line in out.lines() {
        let Ok(line) = line else { break };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
        let r = if v["event"] == "error" { Err(err_of(&v)) } else { each(&v) };
        if let Err(e) = r {
            failure = Some(e);
            let _ = child.kill();
            break;
        }
    }
    let status = child.wait().map_err(io_err("RAR helper"))?;
    match failure {
        Some(e) => Err(e),
        None if !status.success() => Err(Error::Format("the RAR helper stopped unexpectedly".into())),
        None => Ok(()),
    }
}

pub(crate) fn list(path: &Path, password: Option<&str>) -> Result<Vec<Entry>> {
    let mut out = Vec::new();
    run(&["list".as_ref(), path.as_os_str()], password, |v| {
        if v["event"] == "entry" {
            out.push(entry_of(v));
        }
        Ok(())
    })?;
    Ok(out)
}

pub(crate) fn extract(path: &Path, password: Option<&str>, sink: &mut Sink, obs: &mut dyn Observer) -> Result<()> {
    if sink.is_dry() {
        sink.total = list(path, password)?.iter().map(|e| e.size).sum();
        return run(&["test".as_ref(), path.as_os_str()], password, |v| {
            if v["event"] == "entry" {
                sink.count(&entry_of(v), obs)?;
            }
            Ok(())
        });
    }
    sink.total = list(path, password)?.iter().map(|e| e.size).sum();
    // The helper's work folder sits inside the destination: moving out of it is a rename.
    let work = sink.dest().join(format!(".packrat-rar-{}", std::process::id()));
    std::fs::create_dir_all(&work).map_err(io_err(work.display().to_string()))?;
    let res = run(&["extract".as_ref(), path.as_os_str(), work.as_os_str()], password, |v| {
        if v["event"] != "entry" {
            return Ok(());
        }
        let e = entry_of(v);
        if e.is_dir {
            sink.dir(&e, obs)
        } else {
            let i = v["i"].as_u64().unwrap_or(0);
            sink.place(&e, &work.join(i.to_string()), obs)
        }
    });
    let _ = std::fs::remove_dir_all(&work);
    res
}
