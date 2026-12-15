// SPDX-License-Identifier: GPL-3.0-or-later
//! Engine tests: round trips in every format, passwords, malicious archives, conflicts,
//! cancellation, damage detection, and interoperability with macOS's own tools.

use packrat_core::{Conflict, CreateOptions, Entry, Error, ExtractOptions, Format, Observer, Overwrite, Quiet};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join("packrat-tests").join(tag);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// A small tree with the awkward cases.
fn make_tree(root: &Path) -> PathBuf {
    let t = root.join("Sample Folder");
    fs::create_dir_all(t.join("sub/deeper")).unwrap();
    fs::create_dir_all(t.join("empty dir")).unwrap();
    fs::write(t.join("hello.txt"), "hello world\n").unwrap();
    fs::write(t.join("sub/Café naïve – ü.txt"), "unicode name\n").unwrap();
    fs::write(t.join("sub/deeper/data.bin"), (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect::<Vec<u8>>()).unwrap();
    fs::write(t.join("empty.txt"), "").unwrap();
    fs::write(t.join("run.sh"), "#!/bin/sh\necho hi\n").unwrap();
    fs::set_permissions(t.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink("hello.txt", t.join("link to hello")).unwrap();
    fs::write(t.join(".DS_Store"), "mac junk").unwrap();
    fs::write(t.join("._hello.txt"), "mac junk").unwrap();
    let when = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    fs::File::options().write(true).open(t.join("hello.txt")).unwrap().set_times(fs::FileTimes::new().set_modified(when)).unwrap();
    t
}

#[derive(Debug, PartialEq)]
enum Node {
    Dir,
    File(Vec<u8>, u32),
    Link(String),
}

fn snapshot(root: &Path) -> BTreeMap<String, Node> {
    let mut out = BTreeMap::new();
    fn walk(base: &Path, p: &Path, out: &mut BTreeMap<String, Node>) {
        for e in fs::read_dir(p).unwrap() {
            let e = e.unwrap();
            let path = e.path();
            let rel = path.strip_prefix(base).unwrap().to_string_lossy().into_owned();
            let m = fs::symlink_metadata(&path).unwrap();
            if m.file_type().is_symlink() {
                out.insert(rel, Node::Link(fs::read_link(&path).unwrap().to_string_lossy().into_owned()));
            } else if m.is_dir() {
                out.insert(rel, Node::Dir);
                walk(base, &path, out);
            } else {
                out.insert(rel, Node::File(fs::read(&path).unwrap(), m.permissions().mode() & 0o111));
            }
        }
    }
    walk(root, root, &mut out);
    out
}

fn without_junk(mut m: BTreeMap<String, Node>) -> BTreeMap<String, Node> {
    m.retain(|k, _| !k.ends_with(".DS_Store") && !k.rsplit('/').next().unwrap().starts_with("._"));
    m
}

const ALL: [Format; 6] = [Format::Zip, Format::SevenZ, Format::Tar, Format::TarGz, Format::TarXz, Format::TarBz2];

#[test]
fn round_trip_every_format() {
    for f in ALL.iter().copied().chain([Format::TarZst]) {
        let d = scratch(&format!("rt-{}", f.extension()));
        let src = make_tree(&d);
        let arc = d.join(format!("out.{}", f.extension()));
        packrat_core::create(&arc, &[src.clone()], &CreateOptions { format: f, ..Default::default() }, &mut Quiet).unwrap();
        assert_eq!(packrat_core::detect(&arc).unwrap(), f, "{f:?} detected");
        let listed = packrat_core::list(&arc, None).unwrap();
        assert!(listed.iter().all(|e| !e.name.contains(".DS_Store") && !e.name.contains("/._")), "{f:?}: Mac junk left out");
        let dest = d.join("x");
        let s = packrat_core::extract(&arc, &dest, &ExtractOptions::default(), &mut Quiet).unwrap();
        assert!(s.refused.is_empty());
        assert_eq!(snapshot(&dest.join("Sample Folder")), without_junk(snapshot(&src)), "{f:?}: contents, exec bits, links");
        let t = fs::metadata(dest.join("Sample Folder/hello.txt")).unwrap().modified().unwrap();
        let want = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let diff = t.duration_since(want).unwrap_or_else(|e| e.duration());
        assert!(diff <= Duration::from_secs(2), "{f:?}: modification time kept ({diff:?})");
        packrat_core::test(&arc, None, &mut Quiet).unwrap();
        assert!(!arc.with_extension(format!("{}.packrat-partial", f.extension())).exists());
    }
}

#[test]
fn single_file_streams() {
    for f in [Format::Gz, Format::Bz2, Format::Xz, Format::Zst] {
        let d = scratch(&format!("one-{}", f.extension()));
        let src = d.join("notes.txt");
        fs::write(&src, "x".repeat(100_000)).unwrap();
        let arc = d.join(format!("notes.txt.{}", f.extension()));
        packrat_core::create(&arc, &[src.clone()], &CreateOptions { format: f, ..Default::default() }, &mut Quiet).unwrap();
        let dest = d.join("x");
        packrat_core::extract(&arc, &dest, &ExtractOptions::default(), &mut Quiet).unwrap();
        assert_eq!(fs::read(dest.join("notes.txt")).unwrap(), fs::read(&src).unwrap(), "{f:?}");
        let err = packrat_core::create(&d.join("two.gz"), &[src.clone(), src.clone()], &CreateOptions { format: f, ..Default::default() }, &mut Quiet);
        assert!(matches!(err, Err(Error::Unsupported(_))), "{f:?} holds one file only");
    }
}

#[test]
fn passwords_zip_and_7z() {
    for (f, hide) in [(Format::Zip, false), (Format::SevenZ, false), (Format::SevenZ, true)] {
        let d = scratch(&format!("pw-{}-{hide}", f.extension()));
        let src = make_tree(&d);
        let arc = d.join(format!("secret.{}", f.extension()));
        let o = CreateOptions { format: f, password: Some("corr3ct hörse".into()), encrypt_names: hide, ..Default::default() };
        packrat_core::create(&arc, &[src.clone()], &o, &mut Quiet).unwrap();
        let none = packrat_core::extract(&arc, &d.join("a"), &ExtractOptions::default(), &mut Quiet);
        assert!(matches!(none, Err(Error::Password { wrong: false })), "{f:?} {hide}: no password -> {none:?}");
        let bad = packrat_core::extract(&arc, &d.join("b"), &ExtractOptions { password: Some("wrong".into()), ..Default::default() }, &mut Quiet);
        assert!(matches!(bad, Err(Error::Password { .. })), "{f:?} {hide}: wrong password -> {bad:?}");
        assert!(!d.join("b").exists() || fs::read_dir(d.join("b/Sample Folder")).map(|r| r.filter_map(|e| e.ok()).all(|e| !e.file_name().to_string_lossy().ends_with("partial"))).unwrap_or(true));
        let dest = d.join("c");
        packrat_core::extract(&arc, &dest, &ExtractOptions { password: Some("corr3ct hörse".into()), ..Default::default() }, &mut Quiet).unwrap();
        assert_eq!(snapshot(&dest.join("Sample Folder")), without_junk(snapshot(&src)), "{f:?} {hide}");
        if hide {
            assert!(matches!(packrat_core::list(&arc, None), Err(Error::Password { .. })), "names hidden without the password");
        }
    }
}

/// ZipCrypto (the compatible ZIP password): Apple's unzip opens it, PackRat reads it back,
/// wrong passwords are caught, and adding to such an archive keeps the old items readable.
#[test]
fn zipcrypto_passwords_open_in_apple_unzip() {
    let d = scratch("zipcrypto");
    let src = make_tree(&d);
    let arc = d.join("old-style.zip");
    let o = CreateOptions { password: Some("s3cret pw".into()), zip_crypto: true, ..Default::default() };
    packrat_core::create(&arc, &[src.clone()], &o, &mut Quiet).unwrap();
    // marked as encrypted, and not with AES (method 99)
    let raw = fs::read(&arc).unwrap();
    // every local header: (encrypted flag, method); folders carry no data and stay unencrypted
    let heads: Vec<(bool, u16)> = raw.windows(4).enumerate().filter(|(_, w)| *w == b"PK\x03\x04").map(|(i, _)| (raw[i + 6] & 1 == 1, u16::from_le_bytes([raw[i + 8], raw[i + 9]]))).collect();
    assert!(heads.iter().any(|h| h.0), "files are encrypted: {heads:?}");
    assert!(heads.iter().all(|h| h.1 != 99), "not AES: {heads:?}");
    let apple = d.join("apple");
    let st = Command::new("/usr/bin/unzip").args(["-q", "-P", "s3cret pw"]).arg(&arc).arg("-d").arg(&apple).output().unwrap();
    assert!(st.status.success(), "Apple unzip: {}", String::from_utf8_lossy(&st.stderr));
    assert_eq!(without_junk(snapshot(&apple.join("Sample Folder"))), without_junk(snapshot(&src)));
    let wrong = Command::new("/usr/bin/unzip").args(["-q", "-P", "nope"]).arg(&arc).arg("-d").arg(d.join("w")).output().unwrap();
    assert!(!wrong.status.success(), "Apple unzip must refuse a wrong password");
    let bad = packrat_core::extract(&arc, &d.join("b"), &ExtractOptions { password: Some("nope".into()), ..Default::default() }, &mut Quiet);
    assert!(matches!(bad, Err(Error::Password { .. })), "{bad:?}");
    let ours = d.join("ours");
    packrat_core::extract(&arc, &ours, &ExtractOptions { password: Some("s3cret pw".into()), ..Default::default() }, &mut Quiet).unwrap();
    assert_eq!(snapshot(&ours.join("Sample Folder")), without_junk(snapshot(&src)));
    // adding: old items copied unchanged, the new one with the same method
    let extra = d.join("extra");
    fs::create_dir_all(&extra).unwrap();
    fs::write(extra.join("new.txt"), b"new file\n").unwrap();
    packrat_core::add(&arc, &[extra.join("new.txt")], &o, &mut Quiet).unwrap();
    let both = d.join("both");
    let st = Command::new("/usr/bin/unzip").args(["-q", "-P", "s3cret pw"]).arg(&arc).arg("-d").arg(&both).output().unwrap();
    assert!(st.status.success(), "Apple unzip after adding: {}", String::from_utf8_lossy(&st.stderr));
    assert_eq!(fs::read(both.join("new.txt")).unwrap(), b"new file\n");
}

/// Hand-made hostile archives: nothing may land outside the target folder.
#[test]
fn malicious_paths_stay_inside() {
    let d = scratch("evil");
    let outside = d.join("outside");
    fs::create_dir_all(&outside).unwrap();
    // ZIP with ../, absolute, and symlink-then-write-through-it entries
    let zpath = d.join("evil.zip");
    {
        let mut z = zip::ZipWriter::new(fs::File::create(&zpath).unwrap());
        let o = zip::write::SimpleFileOptions::default();
        z.start_file("../outside/dotdot.txt", o).unwrap();
        std::io::Write::write_all(&mut z, b"x").unwrap();
        z.start_file(format!("{}/absolute.txt", outside.display()), o).unwrap();
        std::io::Write::write_all(&mut z, b"x").unwrap();
        z.add_symlink("escape", outside.display().to_string(), o).unwrap();
        z.start_file("escape/through-link.txt", o).unwrap();
        std::io::Write::write_all(&mut z, b"x").unwrap();
        z.start_file("fine.txt", o).unwrap();
        std::io::Write::write_all(&mut z, b"ok").unwrap();
        z.finish().unwrap();
    }
    // tar with ../ (written raw: the tar builder would refuse it)
    let tpath = d.join("evil.tar");
    {
        let mut b = tar::Builder::new(fs::File::create(&tpath).unwrap());
        let mut h = tar::Header::new_gnu();
        h.as_gnu_mut().unwrap().name[..22].copy_from_slice(b"../outside/tardots.txt");
        h.set_size(1);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, &b"x"[..]).unwrap();
        b.finish().unwrap();
    }
    for a in [&zpath, &tpath] {
        let dest = d.join(format!("dest-{}", a.extension().unwrap().to_string_lossy()));
        let s = packrat_core::extract(a, &dest, &ExtractOptions::default(), &mut Quiet).unwrap();
        assert!(!s.refused.is_empty(), "{}: unsafe items reported", a.display());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0, "{}: nothing written outside", a.display());
    }
    assert_eq!(fs::read(d.join("dest-zip/fine.txt")).unwrap(), b"ok");
    // the symlink itself may exist (as a link), but nothing was written through it
    assert!(!outside.join("through-link.txt").exists());
}

struct Answer(Conflict, usize);
impl Observer for Answer {
    fn conflict(&mut self, _p: &Path, _e: &Entry) -> Conflict {
        self.1 += 1;
        self.0
    }
}

#[test]
fn conflicts_replace_skip_keep_both() {
    let d = scratch("conflict");
    let src = make_tree(&d);
    let arc = d.join("a.zip");
    packrat_core::create(&arc, &[src], &CreateOptions::default(), &mut Quiet).unwrap();
    let dest = d.join("x");
    packrat_core::extract(&arc, &dest, &ExtractOptions::default(), &mut Quiet).unwrap();
    fs::write(dest.join("Sample Folder/hello.txt"), "changed").unwrap();
    let mut skip = Answer(Conflict::Skip, 0);
    let s = packrat_core::extract(&arc, &dest, &ExtractOptions::default(), &mut skip).unwrap();
    assert!(skip.1 > 0 && s.skipped == skip.1 as u64);
    assert_eq!(fs::read_to_string(dest.join("Sample Folder/hello.txt")).unwrap(), "changed");
    packrat_core::extract(&arc, &dest, &ExtractOptions { overwrite: Overwrite::Rename, ..Default::default() }, &mut Quiet).unwrap();
    assert_eq!(fs::read_to_string(dest.join("Sample Folder/hello 2.txt")).unwrap(), "hello world\n");
    packrat_core::extract(&arc, &dest, &ExtractOptions { overwrite: Overwrite::Replace, ..Default::default() }, &mut Quiet).unwrap();
    assert_eq!(fs::read_to_string(dest.join("Sample Folder/hello.txt")).unwrap(), "hello world\n");
    let mut cancel = Answer(Conflict::Cancel, 0);
    assert!(matches!(packrat_core::extract(&arc, &dest, &ExtractOptions::default(), &mut cancel), Err(Error::Cancelled)));
}

/// Cancels after a number of progress reports (progress may count compressed bytes).
struct CancelAfter(u64);
impl Observer for CancelAfter {
    fn progress(&mut self, _done: u64, _t: u64, _n: &str) {
        self.0 = self.0.saturating_sub(1);
    }
    fn cancelled(&mut self) -> bool {
        self.0 == 0
    }
}

fn partials(p: &Path) -> usize {
    let mut n = 0;
    if let Ok(rd) = fs::read_dir(p) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().ends_with(".packrat-partial") {
                n += 1;
            }
            if e.path().is_dir() {
                n += partials(&e.path());
            }
        }
    }
    n
}

#[test]
fn cancelling_leaves_nothing_half_done() {
    let d = scratch("cancel");
    let src = d.join("big");
    fs::create_dir_all(&src).unwrap();
    for i in 0..5 {
        fs::write(src.join(format!("f{i}.bin")), vec![i as u8; 3_000_000]).unwrap();
    }
    for f in ALL {
        let arc = d.join(format!("c.{}", f.extension()));
        let r = packrat_core::create(&arc, &[src.clone()], &CreateOptions { format: f, level: 1, ..Default::default() }, &mut CancelAfter(3));
        assert!(matches!(r, Err(Error::Cancelled)), "{f:?} create: {r:?}");
        assert!(!arc.exists() && partials(&d) == 0, "{f:?}: no archive or partial file left");
        packrat_core::create(&arc, &[src.clone()], &CreateOptions { format: f, level: 1, ..Default::default() }, &mut Quiet).unwrap();
        let dest = d.join(format!("x-{}", f.extension()));
        let r = packrat_core::extract(&arc, &dest, &ExtractOptions::default(), &mut CancelAfter(3));
        assert!(matches!(r, Err(Error::Cancelled)), "{f:?} extract: {r:?}");
        assert_eq!(partials(&dest), 0, "{f:?}: no half-written file left");
    }
}

#[test]
fn damaged_archives_are_caught() {
    for f in [Format::Zip, Format::SevenZ, Format::TarGz, Format::TarXz] {
        let d = scratch(&format!("dmg-{}", f.extension()));
        let src = make_tree(&d);
        let arc = d.join(format!("a.{}", f.extension()));
        packrat_core::create(&arc, &[src], &CreateOptions { format: f, level: 1, ..Default::default() }, &mut Quiet).unwrap();
        let mut b = fs::read(&arc).unwrap();
        let mid = b.len() / 2;
        for x in &mut b[mid..mid + 16] {
            *x ^= 0x5A;
        }
        fs::write(&arc, b).unwrap();
        let r = packrat_core::test(&arc, None, &mut Quiet);
        assert!(r.is_err(), "{f:?}: damage must be reported, got {r:?}");
    }
}

fn have(tool: &str) -> bool {
    Command::new("/usr/bin/which").arg(tool).output().map(|o| o.status.success()).unwrap_or(false)
}

#[test]
fn macos_tools_read_ours_and_we_read_theirs() {
    let d = scratch("interop");
    let src = make_tree(&d);
    // ours -> unzip / tar
    let z = d.join("ours.zip");
    packrat_core::create(&z, &[src.clone()], &CreateOptions::default(), &mut Quiet).unwrap();
    if have("unzip") {
        let out = Command::new("unzip").args(["-q", "-d"]).arg(d.join("by-unzip")).arg(&z).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(without_junk(snapshot(&d.join("by-unzip/Sample Folder"))).len(), without_junk(snapshot(&src)).len());
        assert_eq!(fs::read(d.join("by-unzip/Sample Folder/sub/deeper/data.bin")).unwrap(), fs::read(src.join("sub/deeper/data.bin")).unwrap());
    }
    for f in [Format::TarGz, Format::TarBz2, Format::TarXz] {
        let a = d.join(format!("ours.{}", f.extension()));
        packrat_core::create(&a, &[src.clone()], &CreateOptions { format: f, ..Default::default() }, &mut Quiet).unwrap();
        let dest = d.join(format!("by-tar-{}", f.extension()));
        fs::create_dir_all(&dest).unwrap();
        let st = Command::new("/usr/bin/tar").arg("-xf").arg(&a).arg("-C").arg(&dest).status().unwrap();
        assert!(st.success(), "{f:?}");
        assert_eq!(snapshot(&dest.join("Sample Folder")), without_junk(snapshot(&src)), "{f:?} via /usr/bin/tar");
    }
    // theirs -> ours (ditto zip with Mac extras, bsdtar)
    let dz = d.join("ditto.zip");
    assert!(Command::new("/usr/bin/ditto").args(["-c", "-k", "--keepParent"]).arg(&src).arg(&dz).status().unwrap().success());
    let dest = d.join("from-ditto");
    packrat_core::extract(&dz, &dest, &ExtractOptions::default(), &mut Quiet).unwrap();
    assert_eq!(fs::read(dest.join("Sample Folder/sub/deeper/data.bin")).unwrap(), fs::read(src.join("sub/deeper/data.bin")).unwrap());
    let bt = d.join("bsd.tar.gz");
    assert!(Command::new("/usr/bin/tar").arg("-czf").arg(&bt).arg("-C").arg(&d).arg("Sample Folder").status().unwrap().success());
    let dest = d.join("from-bsdtar");
    packrat_core::extract(&bt, &dest, &ExtractOptions::default(), &mut Quiet).unwrap();
    // Apple's tar adds ._ files for Mac extras: compare without Mac bookkeeping on both sides
    assert_eq!(without_junk(snapshot(&dest.join("Sample Folder"))), without_junk(snapshot(&src)), "bsdtar archive");
}

#[test]
fn rar_is_never_created() {
    let d = scratch("rar");
    let src = make_tree(&d);
    let r = packrat_core::create(&d.join("x.rar"), &[src], &CreateOptions { format: Format::Rar, ..Default::default() }, &mut Quiet);
    assert!(matches!(r, Err(Error::Unsupported(_))));
}

#[test]
fn solid_7z_is_much_smaller_for_many_similar_files() {
    let d = scratch("solid");
    let src = d.join("logs");
    fs::create_dir_all(&src).unwrap();
    for i in 0..400 {
        let text: String = (0..200).map(|k| format!("2026-12-13 10:{:02}:{:02} service {} request ok id={}\n", k % 60, i % 60, i % 7, k)).collect();
        fs::write(src.join(format!("log{i:03}.txt")), text).unwrap();
    }
    let solid = d.join("logs.7z");
    packrat_core::create(&solid, &[src.clone()], &CreateOptions { format: Format::SevenZ, ..Default::default() }, &mut Quiet).unwrap();
    let zip = d.join("logs.zip"); // ZIP compresses each file on its own
    packrat_core::create(&zip, &[src.clone()], &CreateOptions::default(), &mut Quiet).unwrap();
    let (s, z) = (fs::metadata(&solid).unwrap().len(), fs::metadata(&zip).unwrap().len());
    println!("400 similar files: solid 7z {s} bytes, zip {z} bytes");
    assert!(s * 3 < z, "solid 7z should be far smaller than per-file ZIP ({s} vs {z})");
    let dest = d.join("x");
    packrat_core::extract(&solid, &dest, &ExtractOptions::default(), &mut Quiet).unwrap();
    assert_eq!(snapshot(&dest.join("logs")), snapshot(&src));
}

fn xattr(p: &Path, name: &str) -> Option<Vec<u8>> {
    let out = Command::new("/usr/bin/xattr").args(["-px", name]).arg(p).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let hex: String = String::from_utf8_lossy(&out.stdout).split_whitespace().collect();
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok()).collect()
}

#[test]
fn mac_extras_come_back_from_ditto_and_apple_tar_archives() {
    let d = scratch("macextras");
    let src = d.join("Docs");
    fs::create_dir_all(&src).unwrap();
    let f = src.join("report.txt");
    fs::write(&f, "report\n").unwrap();
    let set = |name: &str, hex: &str| assert!(Command::new("/usr/bin/xattr").args(["-wx", name, hex]).arg(&f).status().unwrap().success());
    set("com.example.custom", "68656c6c6f"); // "hello"
    set("com.apple.metadata:_kMDItemUserTags", "62706c697374303031"); // any bytes will do
    set("com.apple.ResourceFork", "5253524344415441"); // "RSRCDATA"
    let want = |p: &Path| {
        assert_eq!(xattr(p, "com.example.custom").as_deref(), Some(&b"hello"[..]), "{}", p.display());
        assert_eq!(xattr(p, "com.apple.metadata:_kMDItemUserTags").as_deref(), Some(&b"bplist001"[..]));
        assert_eq!(xattr(p, "com.apple.ResourceFork").as_deref(), Some(&b"RSRCDATA"[..]));
    };
    want(&f);
    let dz = d.join("ditto.zip");
    assert!(Command::new("/usr/bin/ditto").args(["-c", "-k", "--sequesterRsrc", "--keepParent"]).arg(&src).arg(&dz).status().unwrap().success());
    let bt = d.join("apple.tar.gz");
    assert!(Command::new("/usr/bin/tar").arg("-czf").arg(&bt).arg("-C").arg(&d).arg("Docs").status().unwrap().success());
    for a in [&dz, &bt] {
        let names: Vec<String> = packrat_core::list(a, None).unwrap().into_iter().map(|e| e.name).collect();
        assert!(names.iter().any(|n| n.contains("._report.txt")), "{}: the archive carries Mac extras {names:?}", a.display());
        let dest = d.join(format!("x-{}", a.file_name().unwrap().to_string_lossy()));
        packrat_core::extract(a, &dest, &ExtractOptions::default(), &mut Quiet).unwrap();
        want(&dest.join("Docs/report.txt"));
        assert_eq!(fs::read(dest.join("Docs/report.txt")).unwrap(), b"report\n");
        assert!(!dest.join("__MACOSX").exists() && !dest.join("Docs/._report.txt").exists(), "{}: no stray Mac files", a.display());
        // switched off: the extras are plain files, as stored
        let raw = d.join(format!("raw-{}", a.file_name().unwrap().to_string_lossy()));
        packrat_core::extract(a, &raw, &ExtractOptions { mac_extras: false, ..Default::default() }, &mut Quiet).unwrap();
        assert!(raw.join("__MACOSX/Docs/._report.txt").exists() || raw.join("Docs/._report.txt").exists());
    }
}

fn rar_data(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/rar").join(name)
}

#[test]
fn rar_extract_only_through_the_helper() {
    // the helper is built next to the tests' binaries (cargo builds the whole workspace)
    let helper = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/release/packrat-unrar");
    if !helper.exists() {
        eprintln!("packrat-unrar not built; skipping");
        return;
    }
    std::env::set_var("PACKRAT_UNRAR", &helper);
    let d = scratch("rar");
    assert_eq!(packrat_core::detect(&rar_data("solid.rar")).unwrap(), Format::Rar);
    let names: Vec<String> = packrat_core::list(&rar_data("solid.rar"), None).unwrap().into_iter().map(|e| e.name).collect();
    assert!(!names.is_empty());
    let s = packrat_core::extract(&rar_data("solid.rar"), &d.join("solid"), &ExtractOptions::default(), &mut Quiet).unwrap();
    assert_eq!(s.files as usize, names.len());
    for n in &names {
        assert!(d.join("solid").join(n).exists(), "{n}");
    }
    assert!(fs::read_dir(d.join("solid")).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().starts_with(".packrat-rar")), "work folder removed");
    packrat_core::test(&rar_data("solid.rar"), None, &mut Quiet).unwrap();
    // passwords
    let enc = rar_data("crypted.rar");
    assert!(matches!(packrat_core::extract(&enc, &d.join("e1"), &ExtractOptions::default(), &mut Quiet), Err(Error::Password { wrong: false })));
    let bad = ExtractOptions { password: Some("nope".into()), ..Default::default() };
    assert!(matches!(packrat_core::extract(&enc, &d.join("e2"), &bad, &mut Quiet), Err(Error::Password { .. })));
    let good = ExtractOptions { password: Some("unrar".into()), ..Default::default() };
    packrat_core::extract(&enc, &d.join("e3"), &good, &mut Quiet).unwrap();
    assert_eq!(fs::read(d.join("e3/.gitignore")).unwrap().len(), 18);
    // hidden names need the password even to list
    assert!(matches!(packrat_core::list(&rar_data("comment-hpw-password.rar"), None), Err(Error::Password { .. })));
    assert!(!packrat_core::list(&rar_data("comment-hpw-password.rar"), Some("password")).unwrap().is_empty());
    // unicode names, and conflicts as for every format
    packrat_core::extract(&rar_data("unicode.rar"), &d.join("u"), &ExtractOptions::default(), &mut Quiet).unwrap();
    let again = packrat_core::extract(&rar_data("unicode.rar"), &d.join("u"), &ExtractOptions { overwrite: Overwrite::Skip, ..Default::default() }, &mut Quiet).unwrap();
    assert!(again.skipped > 0);
}

#[test]
fn extracting_selected_items_from_inside_a_folder() {
    for f in [Format::Zip, Format::SevenZ, Format::TarGz] {
        let d = scratch(&format!("only-{}", f.extension()));
        let src = make_tree(&d);
        let arc = d.join(format!("a.{}", f.extension()));
        packrat_core::create(&arc, &[src.clone()], &CreateOptions { format: f, ..Default::default() }, &mut Quiet).unwrap();
        let dest = d.join("x");
        let o = ExtractOptions {
            only: vec!["Sample Folder/sub".into(), "Sample Folder/hello.txt".into()],
            base: Some("Sample Folder".into()),
            ..Default::default()
        };
        packrat_core::extract(&arc, &dest, &o, &mut Quiet).unwrap();
        let got: Vec<String> = snapshot(&dest).into_keys().collect();
        assert_eq!(got, vec!["hello.txt", "sub", "sub/Café naïve – ü.txt", "sub/deeper", "sub/deeper/data.bin"], "{f:?}");
        assert_eq!(fs::read(dest.join("sub/deeper/data.bin")).unwrap(), fs::read(src.join("sub/deeper/data.bin")).unwrap());
    }
}

fn opts(f: Format) -> ExtractOptions {
    let _ = f;
    ExtractOptions { overwrite: Overwrite::Replace, ..Default::default() }
}

#[test]
fn split_archives_are_cut_and_read_back_from_any_piece() {
    let d = scratch("split");
    let src = make_tree(&d.join("in"));
    // incompressible data so the archive is bigger than one piece
    let mut x = 12345u64;
    let noise: Vec<u8> = (0..400_000).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x as u8 }).collect();
    fs::write(src.join("noise.bin"), &noise).unwrap();
    let want = without_junk(snapshot(&src));
    for f in [Format::Zip, Format::SevenZ, Format::TarGz] {
        let arc = d.join(format!("s.{}", f.extension()));
        let o = CreateOptions { format: f, volume_size: Some(100 * 1024), ..Default::default() };
        let pieces = packrat_core::create(&arc, &[src.clone()], &o, &mut Quiet).unwrap();
        assert!(pieces.len() >= 4, "{f:?}: {pieces:?}");
        assert!(!arc.exists(), "{f:?}: unsplit file left behind");
        assert!(pieces[0].to_string_lossy().ends_with(".001"));
        for p in &pieces[..pieces.len() - 1] {
            assert_eq!(fs::metadata(p).unwrap().len(), 100 * 1024, "{f:?}: {p:?}");
        }
        // any piece stands for the whole archive
        let third = &pieces[2];
        assert_eq!(packrat_core::first_volume(third), pieces[0]);
        assert_eq!(packrat_core::detect(third).unwrap(), f);
        assert_eq!(packrat_core::stem(third).unwrap(), "s");
        assert!(packrat_core::list(third, None).unwrap().iter().any(|e| e.name.ends_with("noise.bin")));
        packrat_core::test(&pieces[0], None, &mut Quiet).unwrap();
        let out = d.join(format!("out-{}", f.extension()));
        packrat_core::extract(third, &out, &opts(f), &mut Quiet).unwrap();
        assert_eq!(snapshot(&out.join("Sample Folder")), want, "{f:?}");
        // pieces of an earlier archive are never overwritten
        let again = packrat_core::create(&arc, &[src.clone()], &o, &mut Quiet);
        assert!(again.is_err(), "{f:?}");
        // adding to a split archive is refused
        assert!(matches!(packrat_core::add(&pieces[0], &[src.clone()], &CreateOptions::default(), &mut Quiet), Err(Error::Unsupported(_))));
    }
    // joined pieces are an ordinary ZIP for other tools
    let joined = d.join("joined.zip");
    let mut all = Vec::new();
    for i in 1..=20 {
        let p = d.join(format!("s.zip.{i:03}"));
        if !p.exists() {
            break;
        }
        all.extend(fs::read(p).unwrap());
    }
    fs::write(&joined, all).unwrap();
    let st = Command::new("/usr/bin/unzip").arg("-tq").arg(&joined).output().unwrap();
    assert!(st.status.success(), "{}", String::from_utf8_lossy(&st.stdout));
    // small enough for one piece: no numbering
    let small = d.join("small.zip");
    let files = packrat_core::create(&small, &[src.join("hello.txt")], &CreateOptions { volume_size: Some(1 << 20), ..Default::default() }, &mut Quiet).unwrap();
    assert_eq!(files, vec![small.clone()]);
    assert_eq!(packrat_core::parse_size("100M"), Some(100 << 20));
    assert_eq!(packrat_core::parse_size("1.5g"), Some(3 << 29));
    assert_eq!(packrat_core::parse_size("12"), None);
}

#[test]
fn adding_files_to_an_existing_archive() {
    let d = scratch("add");
    let src = make_tree(&d.join("in"));
    let extra = d.join("extra");
    fs::create_dir_all(&extra).unwrap();
    fs::write(extra.join("new.txt"), "new file\n").unwrap();
    for f in [Format::Zip, Format::SevenZ, Format::Tar, Format::TarGz, Format::TarZst] {
        let arc = d.join(format!("a.{}", f.extension()));
        packrat_core::create(&arc, &[src.clone()], &CreateOptions { format: f, ..Default::default() }, &mut Quiet).unwrap();
        // a changed copy of the folder replaces items with the same names, keeps the rest
        let changed = d.join(format!("changed-{}", f.extension())).join("Sample Folder");
        fs::create_dir_all(&changed).unwrap();
        fs::write(changed.join("hello.txt"), "replaced\n").unwrap();
        packrat_core::add(&arc, &[changed.clone(), extra.join("new.txt")], &CreateOptions { format: Format::Zip, ..Default::default() }, &mut Quiet).unwrap();
        assert_eq!(packrat_core::detect(&arc).unwrap(), f, "keeps its own format");
        let out = d.join(format!("out-{}", f.extension()));
        packrat_core::extract(&arc, &out, &opts(f), &mut Quiet).unwrap();
        let mut want = without_junk(snapshot(&src));
        want.insert("hello.txt".into(), Node::File(b"replaced\n".to_vec(), 0));
        assert_eq!(snapshot(&out.join("Sample Folder")), want, "{f:?}");
        assert_eq!(fs::read(out.join("new.txt")).unwrap(), b"new file\n");
        let names: Vec<String> = packrat_core::list(&arc, None).unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names.iter().filter(|n| n.trim_end_matches('/') == "Sample Folder/hello.txt").count(), 1, "{f:?}: {names:?}");
        assert!(fs::read_dir(&d).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".packrat")), "{f:?}: temporary files left");
    }
    // into a folder of the archive
    let z = d.join("into.zip");
    packrat_core::create(&z, &[src.clone()], &CreateOptions::default(), &mut Quiet).unwrap();
    packrat_core::add(&z, &[extra.join("new.txt")], &CreateOptions { into: Some("Sample Folder/sub/".into()), ..Default::default() }, &mut Quiet).unwrap();
    assert!(packrat_core::list(&z, None).unwrap().iter().any(|e| e.name == "Sample Folder/sub/new.txt"));
    let bad = CreateOptions { into: Some("../up".into()), ..Default::default() };
    assert!(packrat_core::add(&z, &[extra.join("new.txt")], &bad, &mut Quiet).is_err());
    // ZIP: old encrypted items are copied as they are; new ones use the password given
    let z = d.join("pw.zip");
    packrat_core::create(&z, &[src.join("hello.txt")], &CreateOptions { password: Some("old".into()), ..Default::default() }, &mut Quiet).unwrap();
    packrat_core::add(&z, &[extra.join("new.txt")], &CreateOptions::default(), &mut Quiet).unwrap();
    let out = d.join("out-pw");
    packrat_core::extract(&z, &out, &ExtractOptions { password: Some("old".into()), ..opts(Format::Zip) }, &mut Quiet).unwrap();
    assert_eq!(fs::read(out.join("hello.txt")).unwrap(), b"hello world\n");
    assert_eq!(fs::read(out.join("new.txt")).unwrap(), b"new file\n");
    // 7z with hidden names: needs the password, and the archive is untouched without it
    let s = d.join("pw.7z");
    let o = CreateOptions { format: Format::SevenZ, password: Some("pw".into()), encrypt_names: true, ..Default::default() };
    packrat_core::create(&s, &[src.clone()], &o, &mut Quiet).unwrap();
    let before = fs::read(&s).unwrap();
    let r = packrat_core::add(&s, &[extra.join("new.txt")], &CreateOptions { format: Format::SevenZ, ..Default::default() }, &mut Quiet);
    assert!(matches!(r, Err(Error::Password { .. })), "{r:?}");
    assert_eq!(fs::read(&s).unwrap(), before);
    packrat_core::add(&s, &[extra.join("new.txt")], &o, &mut Quiet).unwrap();
    assert!(packrat_core::list(&s, None).is_err(), "names still hidden");
    assert!(packrat_core::list(&s, Some("pw")).unwrap().iter().any(|e| e.name == "new.txt"));
    // cancelled: the archive stays as it was
    let z2 = d.join("cancel.zip");
    packrat_core::create(&z2, &[src.clone()], &CreateOptions::default(), &mut Quiet).unwrap();
    let before = fs::read(&z2).unwrap();
    struct Stop;
    impl Observer for Stop {
        fn cancelled(&mut self) -> bool {
            true
        }
    }
    assert!(matches!(packrat_core::add(&z2, &[src.clone()], &CreateOptions::default(), &mut Stop), Err(Error::Cancelled)));
    assert_eq!(fs::read(&z2).unwrap(), before);
    // never for RAR or single-file streams
    let gz = d.join("one.gz");
    packrat_core::create(&gz, &[src.join("hello.txt")], &CreateOptions { format: Format::Gz, ..Default::default() }, &mut Quiet).unwrap();
    assert!(matches!(packrat_core::add(&gz, &[extra.join("new.txt")], &CreateOptions::default(), &mut Quiet), Err(Error::Unsupported(_))));
}

#[test]
fn smart_extract_to_folder_avoids_double_folders() {
    let d = scratch("smart");
    let src = make_tree(&d.join("in"));
    let x = opts(Format::Zip);
    // one folder inside, named like the archive: "Sample Folder.zip" -> "Sample Folder/"
    let a = d.join("Sample Folder.zip");
    packrat_core::create(&a, &[src.clone()], &CreateOptions::default(), &mut Quiet).unwrap();
    let (_, at) = packrat_core::extract_to_folder(&a, true, &x, &mut Quiet).unwrap();
    assert_eq!(at, d.join("Sample Folder"));
    assert!(at.join("hello.txt").is_file());
    // again: "Sample Folder" is taken now, so it becomes "Sample Folder 2/" (still no double folder)
    let (_, at2) = packrat_core::extract_to_folder(&a, true, &x, &mut Quiet).unwrap();
    assert_eq!(at2, d.join("Sample Folder 2"));
    assert!(at2.join("hello.txt").is_file());
    // a differently named archive holding that folder, while "Sample Folder" and "… 2" exist
    let a2 = d.join("backup.zip");
    fs::copy(&a, &a2).unwrap();
    let (_, at3) = packrat_core::extract_to_folder(&a2, true, &x, &mut Quiet).unwrap();
    assert_eq!(at3, d.join("Sample Folder 3"));
    assert!(at3.join("hello.txt").is_file());
    assert!(!d.join("backup").exists());
    // one file inside: lands next to the archive
    let b = d.join("report.zip");
    packrat_core::create(&b, &[src.join("hello.txt")], &CreateOptions::default(), &mut Quiet).unwrap();
    let (_, at) = packrat_core::extract_to_folder(&b, true, &x, &mut Quiet).unwrap();
    assert_eq!(at, d.join("hello.txt"));
    // …and when that name is taken, it stays in a folder named after the archive
    let (_, at) = packrat_core::extract_to_folder(&b, true, &x, &mut Quiet).unwrap();
    assert_eq!(at, d.join("report"));
    assert!(at.join("hello.txt").is_file());
    // several items: a folder named after the archive
    let c = d.join("several.7z");
    packrat_core::create(&c, &[src.join("hello.txt"), src.join("sub")], &CreateOptions { format: Format::SevenZ, ..Default::default() }, &mut Quiet).unwrap();
    let (_, at) = packrat_core::extract_to_folder(&c, true, &x, &mut Quiet).unwrap();
    assert_eq!(at, d.join("several"));
    assert!(at.join("hello.txt").is_file() && at.join("sub").is_dir());
    // not smart: always the folder
    let (_, at) = packrat_core::extract_to_folder(&b, false, &x, &mut Quiet).unwrap();
    assert_eq!(at, d.join("report 2"));
    assert!(at.join("hello.txt").is_file());
    assert!(fs::read_dir(&d).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().starts_with(".packrat")));
}

#[test]
fn checksums_match_known_values_and_apple_tools() {
    use packrat_core::Algo;
    let d = scratch("sums");
    let f = d.join("check.txt");
    fs::write(&f, "123456789").unwrap();
    // standard check values
    assert_eq!(packrat_core::checksum_file(&f, Algo::Crc32).unwrap(), "cbf43926");
    assert_eq!(packrat_core::checksum_file(&f, Algo::Crc64).unwrap(), "995dc9bbdf1939fa");
    let src = make_tree(&d.join("in"));
    let mut got = Vec::new();
    packrat_core::checksums(&[src.clone(), f.clone()], &Algo::ALL, &mut Quiet, &mut |s| got.push(s)).unwrap();
    assert!(got.iter().any(|s| s.name == "Sample Folder/sub/deeper/data.bin"));
    assert!(!got.iter().any(|s| s.name.ends_with("link to hello")), "links are not followed");
    for s in &got {
        for (a, bits) in [(Algo::Sha1, "1"), (Algo::Sha256, "256"), (Algo::Sha512, "512")] {
            let out = Command::new("/usr/bin/shasum").args(["-a", bits]).arg(&s.path).output().unwrap();
            let want = String::from_utf8_lossy(&out.stdout).split_whitespace().next().unwrap().to_string();
            assert_eq!(s.sums.iter().find(|x| x.0 == a).unwrap().1, want, "{} {:?}", s.name, a);
        }
    }
    // cksum -o 3 is the POSIX CRC; macOS's "crc32" tool is not always there, so compare with zip's stored CRC
    let z = d.join("c.zip");
    packrat_core::create(&z, &[f.clone()], &CreateOptions { level: 0, ..Default::default() }, &mut Quiet).unwrap();
    let mut za = zip::ZipArchive::new(fs::File::open(&z).unwrap()).unwrap();
    assert_eq!(format!("{:08x}", za.by_index(0).unwrap().crc32()), "cbf43926");
}

#[test]
fn more_compression_methods_inside_zip_and_7z() {
    let d = scratch("methods");
    let text: Vec<u8> = (0..20_000u32).flat_map(|i| format!("row {i} of some fairly repetitive text\n").into_bytes()).collect();
    let x = ExtractOptions { overwrite: Overwrite::Replace, ..Default::default() };
    // 7z made by the 7-Zip forks: Zstd, Brotli, LZ4, Deflate (and PPMd, BZip2 of 7-Zip itself)
    use sevenz_rust2::{ArchiveEntry, ArchiveWriter, EncoderMethod};
    for (tag, m) in [("zstd", EncoderMethod::ZSTD), ("brotli", EncoderMethod::BROTLI), ("lz4", EncoderMethod::LZ4),
                     ("deflate", EncoderMethod::DEFLATE), ("ppmd", EncoderMethod::PPMD), ("bzip2", EncoderMethod::BZIP2)] {
        let a = d.join(format!("{tag}.7z"));
        let mut w = ArchiveWriter::create(&a).unwrap();
        w.set_content_methods(vec![m.into()]);
        w.push_archive_entry(ArchiveEntry::new_file("t.txt"), Some(&text[..])).unwrap();
        w.finish().unwrap();
        packrat_core::test(&a, None, &mut Quiet).unwrap_or_else(|e| panic!("{tag}: {e}"));
        let out = d.join(format!("out-{tag}"));
        packrat_core::extract(&a, &out, &x, &mut Quiet).unwrap();
        assert_eq!(fs::read(out.join("t.txt")).unwrap(), text, "{tag}");
    }
    // ZIP with PPMd and XZ
    for (tag, m) in [("ppmd", zip::CompressionMethod::Ppmd), ("xz", zip::CompressionMethod::Xz)] {
        let a = d.join(format!("{tag}.zip"));
        let mut z = zip::ZipWriter::new(fs::File::create(&a).unwrap());
        z.start_file("t.txt", zip::write::SimpleFileOptions::default().compression_method(m)).unwrap();
        std::io::Write::write_all(&mut z, &text).unwrap();
        z.finish().unwrap();
        let out = d.join(format!("out-z{tag}"));
        packrat_core::extract(&a, &out, &x, &mut Quiet).unwrap_or_else(|e| panic!("{tag}: {e}"));
        assert_eq!(fs::read(out.join("t.txt")).unwrap(), text, "{tag}");
    }
    // ZIP with Deflate64 (method 9, as Windows Explorer makes for big files)
    let a = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/zip/deflate64.zip");
    let out = d.join("out-d64");
    packrat_core::extract(&a, &out, &x, &mut Quiet).unwrap();
    let want: Vec<u8> = (0..3000).flat_map(|i| format!("line {i:05} of a Deflate64 test file\n").into_bytes()).collect();
    assert_eq!(fs::read(out.join("deflate64.txt")).unwrap(), want);
}

#[test]
fn archives_under_other_names() {
    let d = scratch("aliases");
    let src = make_tree(&d.join("in"));
    let x = ExtractOptions { overwrite: Overwrite::Replace, ..Default::default() };
    for (ext, f) in [("cbz", Format::Zip), ("jar", Format::Zip), ("epub", Format::Zip), ("apk", Format::Zip), ("cb7", Format::SevenZ), ("cbt", Format::Tar)] {
        let a = d.join(format!("My Comic.{ext}"));
        packrat_core::create(&a, &[src.clone()], &CreateOptions { format: f, ..Default::default() }, &mut Quiet).unwrap();
        assert_eq!(packrat_core::detect(&a).unwrap(), f, "{ext}");
        assert_eq!(packrat_core::stem(&a).unwrap(), "My Comic", "{ext}");
        let (_, at) = packrat_core::extract_to_folder(&a, false, &x, &mut Quiet).unwrap();
        assert!(at.join("Sample Folder/hello.txt").is_file(), "{ext}");
        assert_eq!(Format::parse("cb7"), Some(Format::SevenZ));
    }
    // .cbr = RAR
    let rar = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/rar");
    let first = fs::read_dir(&rar).unwrap().map(|e| e.unwrap().path()).find(|p| p.extension().is_some_and(|e| e == "rar")).unwrap();
    let cbr = d.join("x.cbr");
    fs::copy(&first, &cbr).unwrap();
    assert_eq!(packrat_core::detect(&cbr).unwrap(), Format::Rar);
    assert_eq!(packrat_core::stem(&cbr).unwrap(), "x");
}

#[test]
fn more_single_file_compressions() {
    let d = scratch("streams2");
    let src = make_tree(&d.join("in"));
    let x = ExtractOptions { overwrite: Overwrite::Replace, ..Default::default() };
    let want = without_junk(snapshot(&src));
    // round trips: single files and tars, every level kind
    for (f, single) in [(Format::Lz4, Format::Lz4), (Format::Lzma, Format::Lzma), (Format::Lz, Format::Lz), (Format::Br, Format::Br)] {
        let _ = single;
        for level in [1, 5, 9] {
            let one = d.join(format!("one-{level}.{}", f.extension()));
            packrat_core::create(&one, &[src.join("sub/deeper/data.bin")], &CreateOptions { format: f, level, ..Default::default() }, &mut Quiet).unwrap();
            assert_eq!(packrat_core::detect(&one).unwrap(), f, "{f:?}");
            let out = d.join(format!("o-{level}-{}", f.extension()));
            packrat_core::extract(&one, &out, &x, &mut Quiet).unwrap();
            assert_eq!(fs::read(out.join(format!("one-{level}"))).unwrap(), fs::read(src.join("sub/deeper/data.bin")).unwrap(), "{f:?}");
        }
    }
    for f in [Format::TarLz4, Format::TarLzma, Format::TarLz, Format::TarBr] {
        let a = d.join(format!("t.{}", f.extension()));
        packrat_core::create(&a, &[src.clone()], &CreateOptions { format: f, ..Default::default() }, &mut Quiet).unwrap();
        assert_eq!(packrat_core::detect(&a).unwrap(), f, "{f:?}");
        let out = d.join(format!("t-{}", f.extension()));
        packrat_core::extract(&a, &out, &x, &mut Quiet).unwrap();
        assert_eq!(snapshot(&out.join("Sample Folder")), want, "{f:?}");
        // and adding to it works too
        packrat_core::add(&a, &[src.join("hello.txt")], &CreateOptions::default(), &mut Quiet).unwrap();
        assert!(packrat_core::list(&a, None).unwrap().iter().any(|e| e.name == "hello.txt"), "{f:?}");
    }
    // Apple's tar (libarchive) reads ours and we read its lzma / lzip tars
    for (f, flag) in [(Format::TarLzma, "--lzma"), (Format::TarLz, "--lzip")] {
        let ours = d.join(format!("t.{}", f.extension()));
        let st = Command::new("/usr/bin/tar").arg("-tf").arg(&ours).output().unwrap();
        assert!(st.status.success() && String::from_utf8_lossy(&st.stdout).contains("Sample Folder/hello.txt"), "{f:?} {}", String::from_utf8_lossy(&st.stderr));
        let theirs = d.join(format!("apple.{}", f.extension()));
        let st = Command::new("/usr/bin/tar").arg("-c").arg(flag).arg("-f").arg(&theirs).arg("-C").arg(src.parent().unwrap()).arg("Sample Folder").status().unwrap();
        assert!(st.success());
        assert_eq!(packrat_core::detect(&theirs).unwrap(), f, "{f:?}");
        let out = d.join(format!("apple-{}", f.extension()));
        packrat_core::extract(&theirs, &out, &x, &mut Quiet).unwrap();
        assert!(out.join("Sample Folder/sub/deeper/data.bin").is_file(), "{f:?}");
    }
    // .Z from the real `compress` program: small, and big enough for code-width changes and
    // table resets (mixed text and noise)
    let mut big: Vec<u8> = Vec::new();
    let mut r = 99u64;
    for i in 0..400_000u32 {
        if i % 3 == 0 {
            r ^= r << 13; r ^= r >> 7; r ^= r << 17;
            big.extend_from_slice(&r.to_le_bytes()[..3]);
        } else {
            big.extend_from_slice(format!("{} ", i % 977).as_bytes());
        }
    }
    for (name, data) in [("small.txt", b"hello hello hello hello\n".to_vec()), ("big.bin", big)] {
        let p = d.join(name);
        fs::write(&p, &data).unwrap();
        let st = Command::new("/usr/bin/compress").arg("-f").arg(&p).status().unwrap();
        assert!(st.success() || st.code() == Some(2), "compress failed"); // 2 = "file got bigger" (still written with -f)
        let z = d.join(format!("{name}.Z"));
        assert_eq!(packrat_core::detect(&z).unwrap(), Format::Z);
        let out = d.join(format!("z-{name}"));
        packrat_core::extract(&z, &out, &x, &mut Quiet).unwrap();
        assert_eq!(fs::read(out.join(name)).unwrap(), data, "{name}");
    }
    // tar.Z from Apple's tar
    let tz = d.join("apple.tar.Z");
    assert!(Command::new("/usr/bin/tar").arg("-cZf").arg(&tz).arg("-C").arg(src.parent().unwrap()).arg("Sample Folder").status().unwrap().success());
    assert_eq!(packrat_core::detect(&tz).unwrap(), Format::TarZ);
    let out = d.join("tz");
    packrat_core::extract(&tz, &out, &x, &mut Quiet).unwrap();
    assert_eq!(fs::read(out.join("Sample Folder/sub/deeper/data.bin")).unwrap(), fs::read(src.join("sub/deeper/data.bin")).unwrap());
    // .Z is extract only
    assert!(matches!(
        packrat_core::create(&d.join("x.Z"), &[src.join("hello.txt")], &CreateOptions { format: Format::Z, ..Default::default() }, &mut Quiet),
        Err(Error::Unsupported(_))
    ));
}

/// Run a tool in a folder; panics with its output when it fails.
fn tool(dir: &Path, cmd: &str, args: &[&str], stdin: Option<&[u8]>) {
    let mut c = Command::new(cmd);
    c.args(args).current_dir(dir).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut ch = c.spawn().unwrap();
    if let Some(i) = stdin {
        std::io::Write::write_all(ch.stdin.as_mut().unwrap(), i).unwrap();
    }
    drop(ch.stdin.take());
    let o = ch.wait_with_output().unwrap();
    assert!(o.status.success(), "{cmd} {args:?}: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
}

fn extract_fresh(a: &Path, out: &Path, pw: Option<&str>) -> packrat_core::Summary {
    let _ = fs::remove_dir_all(out);
    let x = ExtractOptions { overwrite: Overwrite::Replace, password: pw.map(str::to_string), ..Default::default() };
    packrat_core::extract(a, out, &x, &mut Quiet).unwrap_or_else(|e| panic!("{}: {e}", a.display()))
}

#[test]
fn unix_and_windows_containers() {
    let d = scratch("containers");
    let src = make_tree(&d.join("in"));
    let base = src.parent().unwrap();
    let data = fs::read(src.join("sub/deeper/data.bin")).unwrap();
    fs::hard_link(src.join("run.sh"), src.join("run-link.sh")).unwrap();
    // cpio in every flavour macOS's cpio writes, with symlinks and hard links
    let files = "Sample Folder\nSample Folder/hello.txt\nSample Folder/run.sh\nSample Folder/run-link.sh\nSample Folder/link to hello\nSample Folder/sub\nSample Folder/sub/deeper\nSample Folder/sub/deeper/data.bin\n";
    for fmt in ["newc", "odc", "bin"] {
        let a = d.join(format!("t-{fmt}.cpio"));
        tool(base, "/usr/bin/cpio", &["-o", "-H", fmt, "-O", a.to_str().unwrap()], Some(files.as_bytes()));
        assert_eq!(packrat_core::detect(&a).unwrap(), Format::Cpio, "{fmt}");
        let out = d.join(format!("cpio-{fmt}"));
        extract_fresh(&a, &out, None);
        assert_eq!(fs::read(out.join("Sample Folder/sub/deeper/data.bin")).unwrap(), data, "{fmt}");
        assert_eq!(fs::read(out.join("Sample Folder/run-link.sh")).unwrap(), fs::read(src.join("run.sh")).unwrap(), "{fmt}");
        assert_eq!(fs::read_link(out.join("Sample Folder/link to hello")).unwrap(), Path::new("hello.txt"), "{fmt}");
        assert_eq!(fs::metadata(out.join("Sample Folder/run.sh")).unwrap().permissions().mode() & 0o111, 0o111, "{fmt}");
        packrat_core::test(&a, None, &mut Quiet).unwrap();
    }
    // ar with BSD long names (macOS's ar), and a Debian package
    let ar = d.join("lib.a");
    fs::write(d.join("a-rather-long-member-name.txt"), "long name\n").unwrap();
    fs::write(d.join("short.o"), "o").unwrap();
    tool(&d, "/usr/bin/ar", &["rc", "lib.a", "a-rather-long-member-name.txt", "short.o"], None);
    assert_eq!(packrat_core::detect(&ar).unwrap(), Format::Ar);
    let names: Vec<String> = packrat_core::list(&ar, None).unwrap().into_iter().map(|e| e.name).collect();
    assert!(names.contains(&"a-rather-long-member-name.txt".to_string()) && names.contains(&"short.o".to_string()), "{names:?}");
    let out = d.join("ar-out");
    extract_fresh(&ar, &out, None);
    assert_eq!(fs::read(out.join("a-rather-long-member-name.txt")).unwrap(), b"long name\n");
    // GNU ar long names ("//" table), written by hand
    let mut g = b"!<arch>\n".to_vec();
    let table = b"a-gnu-style-very-long-name.txt/\n";
    g.extend(format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "//", "", "", "", "", table.len()).as_bytes());
    g.extend(table);
    g.extend(format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "/0", "1700000000", "0", "0", "100644", 5).as_bytes());
    g.extend(b"gnu!\n\n");
    let gnu = d.join("gnu.a");
    fs::write(&gnu, &g).unwrap();
    let out = d.join("gnu-out");
    extract_fresh(&gnu, &out, None);
    assert_eq!(fs::read(out.join("a-gnu-style-very-long-name.txt")).unwrap(), b"gnu!\n");
    let debdir = d.join("deb");
    fs::create_dir_all(&debdir).unwrap();
    fs::write(debdir.join("debian-binary"), "2.0\n").unwrap();
    tool(base, "/usr/bin/tar", &["-czf", debdir.join("control.tar.gz").to_str().unwrap(), "Sample Folder/hello.txt"], None);
    tool(base, "/usr/bin/tar", &["-cJf", debdir.join("data.tar.xz").to_str().unwrap(), "Sample Folder"], None);
    tool(&debdir, "/usr/bin/ar", &["rc", "pkg.deb", "debian-binary", "control.tar.gz", "data.tar.xz"], None);
    let deb = debdir.join("pkg.deb");
    let names: Vec<String> = packrat_core::list(&deb, None).unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(names, ["debian-binary", "control.tar.gz", "data.tar.xz"]);
    // RPM: lead, empty signature and header, gzip'd newc cpio (what rpmbuild writes)
    let newc = fs::read(d.join("t-newc.cpio")).unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, &newc).unwrap();
    let mut rpm = vec![0xED, 0xAB, 0xEE, 0xDB, 3, 0];
    rpm.resize(96, 0);
    for _ in 0..2 {
        rpm.extend([0x8E, 0xAD, 0xE8, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
    rpm.extend(gz.finish().unwrap());
    let rp = d.join("x.rpm");
    fs::write(&rp, rpm).unwrap();
    assert_eq!(packrat_core::detect(&rp).unwrap(), Format::Rpm);
    let out = d.join("rpm-out");
    extract_fresh(&rp, &out, None);
    assert_eq!(fs::read(out.join("Sample Folder/sub/deeper/data.bin")).unwrap(), data);
    // CAB (MSZIP), written with the cab crate's builder
    let cabp = d.join("x.cab");
    {
        let mut b = cab::CabinetBuilder::new();
        let folder = b.add_folder(cab::CompressionType::MsZip);
        folder.add_file("hello.txt");
        folder.add_file("sub\\data.bin");
        let mut w = b.build(fs::File::create(&cabp).unwrap()).unwrap();
        while let Some(mut fw) = w.next_file().unwrap() {
            let body = if fw.file_name() == "hello.txt" { b"hello cab\n".to_vec() } else { data.clone() };
            std::io::Write::write_all(&mut fw, &body).unwrap();
        }
        w.finish().unwrap();
    }
    assert_eq!(packrat_core::detect(&cabp).unwrap(), Format::Cab);
    let out = d.join("cab-out");
    extract_fresh(&cabp, &out, None);
    assert_eq!(fs::read(out.join("sub/data.bin")).unwrap(), data);
    assert_eq!(fs::read(out.join("hello.txt")).unwrap(), b"hello cab\n");
    // LHA, level-0 header, stored (-lh0-), written by hand
    let body = b"hello from an LHA archive\n";
    let crc16 = |b: &[u8]| b.iter().fold(0u16, |mut c, &x| {
        c ^= x as u16;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xA001 } else { c >> 1 };
        }
        c
    });
    let name = b"docs\\readme.txt";
    let mut h = Vec::new();
    h.extend(b"-lh0-");
    h.extend((body.len() as u32).to_le_bytes());
    h.extend((body.len() as u32).to_le_bytes());
    h.extend(((((2024 - 1980) << 9) | (5 << 5) | 17) << 16 | (12 << 11) as u32).to_le_bytes());
    h.push(0x20);
    h.push(0);
    h.push(name.len() as u8);
    h.extend(name);
    h.extend(crc16(body).to_le_bytes());
    let sum = h.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    let mut lzh = vec![h.len() as u8, sum];
    lzh.extend(&h);
    lzh.extend(body);
    lzh.push(0);
    let lp = d.join("x.lzh");
    fs::write(&lp, lzh).unwrap();
    assert_eq!(packrat_core::detect(&lp).unwrap(), Format::Lzh);
    let out = d.join("lzh-out");
    extract_fresh(&lp, &out, None);
    assert_eq!(fs::read(out.join("docs/readme.txt")).unwrap(), body);
    // self-extracting programs: a 7z and a ZIP after a (fake) Windows program
    let stub: Vec<u8> = b"MZ".iter().copied().chain((0..50_000u32).map(|i| (i * 31 % 251) as u8)).collect();
    for f in [Format::SevenZ, Format::Zip] {
        let a = d.join(format!("inner.{}", f.extension()));
        packrat_core::create(&a, &[src.clone()], &CreateOptions { format: f, ..Default::default() }, &mut Quiet).unwrap();
        let exe = d.join(format!("setup-{}.exe", f.extension()));
        fs::write(&exe, [stub.clone(), fs::read(&a).unwrap()].concat()).unwrap();
        assert_eq!(packrat_core::detect(&exe).unwrap(), f);
        let out = d.join(format!("sfx-{}", f.extension()));
        extract_fresh(&exe, &out, None);
        assert_eq!(fs::read(out.join("Sample Folder/sub/deeper/data.bin")).unwrap(), data, "{f:?}");
    }
    let plain = d.join("plain.exe");
    fs::write(&plain, &stub).unwrap();
    assert!(packrat_core::detect(&plain).is_err(), "a program without an archive");
    // never changed or created
    assert!(matches!(packrat_core::add(&cabp, &[src.join("hello.txt")], &CreateOptions::default(), &mut Quiet), Err(Error::Unsupported(_))));
}

#[test]
fn mac_disk_images_and_installers() {
    let d = scratch("diskimg");
    let src = make_tree(&d.join("in"));
    let data = fs::read(src.join("sub/deeper/data.bin")).unwrap();
    // DMG (compressed) — and its .DS_Store / .fseventsd are left out
    tool(&d, "/usr/bin/hdiutil", &["create", "-quiet", "-volname", "Test Disk", "-srcfolder", src.to_str().unwrap(), "-format", "UDZO", "t.dmg"], None);
    let dmg = d.join("t.dmg");
    assert_eq!(packrat_core::detect(&dmg).unwrap(), Format::DiskImage);
    let names: Vec<String> = packrat_core::list(&dmg, None).unwrap().into_iter().map(|e| e.name).collect();
    assert!(names.contains(&"sub/deeper/data.bin".to_string()), "{names:?}");
    assert!(!names.iter().any(|n| n.contains(".fseventsd") || n.ends_with(".DS_Store")), "{names:?}");
    let out = d.join("dmg-out");
    extract_fresh(&dmg, &out, None);
    assert_eq!(fs::read(out.join("sub/deeper/data.bin")).unwrap(), data);
    assert_eq!(fs::read_link(out.join("link to hello")).unwrap(), Path::new("hello.txt"));
    // the image is detached again
    let info = Command::new("/usr/bin/hdiutil").arg("info").output().unwrap();
    assert!(!String::from_utf8_lossy(&info.stdout).contains(dmg.to_str().unwrap()), "still attached");
    // encrypted DMG: password needed, wrong one refused
    tool(&d, "/usr/bin/hdiutil", &["create", "-quiet", "-encryption", "AES-256", "-stdinpass", "-volname", "Secret", "-srcfolder", src.to_str().unwrap(), "-format", "UDZO", "s.dmg"], Some(b"pw123"));
    let sdmg = d.join("s.dmg");
    assert!(matches!(packrat_core::list(&sdmg, None), Err(Error::Password { wrong: false })));
    assert!(matches!(packrat_core::list(&sdmg, Some("nope")), Err(Error::Password { wrong: true })));
    let out = d.join("sdmg-out");
    extract_fresh(&sdmg, &out, Some("pw123"));
    assert_eq!(fs::read(out.join("hello.txt")).unwrap(), b"hello world\n");
    // ISO (ISO 9660 + Joliet)
    tool(&d, "/usr/bin/hdiutil", &["makehybrid", "-quiet", "-iso", "-joliet", "-o", "t.iso", src.to_str().unwrap()], None);
    let iso = d.join("t.iso");
    assert_eq!(packrat_core::detect(&iso).unwrap(), Format::DiskImage);
    let renamed = d.join("disc-image.bin");
    fs::copy(&iso, &renamed).unwrap();
    assert_eq!(packrat_core::detect(&renamed).unwrap(), Format::DiskImage, "ISO found by content");
    let out = d.join("iso-out");
    extract_fresh(&iso, &out, None);
    assert_eq!(fs::read(out.join("sub/deeper/data.bin")).unwrap(), data);
    // installer package: Payload unpacked as folders
    let root = d.join("pkgroot/Applications/Demo.app/Contents");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("Info.plist"), "<plist/>\n").unwrap();
    tool(&d, "/usr/bin/pkgbuild", &["--quiet", "--root", "pkgroot", "--identifier", "org.example.packrat-test", "--version", "1", "demo.pkg"], None);
    let pkg = d.join("demo.pkg");
    assert_eq!(packrat_core::detect(&pkg).unwrap(), Format::Pkg);
    let names: Vec<String> = packrat_core::list(&pkg, None).unwrap().into_iter().map(|e| e.name).collect();
    assert!(names.iter().any(|n| n.ends_with("Payload/Applications/Demo.app/Contents/Info.plist")), "{names:?}");
    let out = d.join("pkg-out");
    extract_fresh(&pkg, &out, None);
    let found = names.iter().find(|n| n.ends_with("Info.plist")).unwrap();
    assert_eq!(fs::read(out.join(found)).unwrap(), b"<plist/>\n");
    // plain xar
    tool(src.parent().unwrap(), "/usr/bin/xar", &["-cf", d.join("t.xar").to_str().unwrap(), "Sample Folder"], None);
    let out = d.join("xar-out");
    extract_fresh(&d.join("t.xar"), &out, None);
    assert_eq!(fs::read(out.join("Sample Folder/sub/deeper/data.bin")).unwrap(), data);
}
