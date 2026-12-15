// SPDX-License-Identifier: GPL-3.0-or-later
//! packrat — PackRat's command-line tool (the app and the Finder menu drive it with --json).
//! EXPERIMENTAL — use at your own risk; keep backups.

use packrat_core::{Algo, Conflict, CreateOptions, Entry, Error, ExtractOptions, Format, Observer, Overwrite, Summary};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

const USAGE: &str = "packrat — archives for macOS (EXPERIMENTAL)
usage:
  packrat list    <archive> [--password-stdin] [--json]
  packrat test    <archive> [--password-stdin] [--json]
  packrat extract <archive> [-o <folder> | --here | --to-folder] [--overwrite ask|replace|skip|rename]
                            [--only <name>]... [--base <folder>] [--no-mac-extras] [--password-stdin] [--json]
      --here       into the archive's own folder (\"Extract Here\")
      --to-folder  into a new folder named after the archive (\"Extract to name/\"; default). An archive
                   holding one folder or one file gets no extra folder around it (no name/name/);
                   --plain-folder always makes the folder.
  packrat add     <archive> <file|folder>... [--format zip|7z|tar|tar.gz|tar.bz2|tar.xz|tar.zst|tar.lz4|tar.lzma|tar.lz|tar.br|gz|bz2|xz|zst|lz4|lzma|lz|br]
                            [--level 0-9] [--volume 100M] [--password-stdin] [--encrypt-names] [--zip-encryption aes256|zipcrypto] [--keep-mac-files] [--json]
      An existing archive gets the files added (same names replaced; its own format is kept).
      --into FOLDER puts the added items into that folder of an existing archive.
      --volume SIZE cuts a new archive into pieces name.001, name.002, … (k/m/g = KiB/MiB/GiB).
  Split archives: give any piece (name.7z.001) to list, test or extract.
  packrat hash    <file|folder>... [--algo crc32,crc64,sha1,sha256,sha512|all] [--json]
      checksums of files (folders: every file in them); default sha256
  --password-stdin reads the password from the first line of standard input.
  --json writes one JSON event per line; conflicts are then answered on standard input with
  replace | skip | rename | cancel.";

static CANCEL: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: i32) {
    CANCEL.store(true, Ordering::SeqCst);
}

fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

struct Cli {
    json: bool,
    last: Instant,
    stdin: std::io::StdinLock<'static>,
}

impl Cli {
    fn emit(&self, line: String) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

impl Observer for Cli {
    fn progress(&mut self, done: u64, total: u64, name: &str) {
        // at most ~10 updates a second
        if self.last.elapsed().as_millis() < 100 && done < total {
            return;
        }
        self.last = Instant::now();
        if self.json {
            self.emit(format!("{{\"event\":\"progress\",\"done\":{done},\"total\":{total},\"name\":{}}}", json_str(name)));
        } else if total > 0 && unsafe { libc::isatty(2) } == 1 {
            eprint!("\r{:3}%  {}", (done * 100 / total).min(100), name.chars().take(70).collect::<String>());
        }
    }
    fn cancelled(&mut self) -> bool {
        CANCEL.load(Ordering::SeqCst)
    }
    fn conflict(&mut self, existing: &Path, incoming: &Entry) -> Conflict {
        if !self.json {
            return Conflict::Rename;
        }
        let size = std::fs::metadata(existing).map(|m| m.len()).unwrap_or(0);
        self.emit(format!(
            "{{\"event\":\"conflict\",\"path\":{},\"existing_size\":{size},\"incoming_size\":{}}}",
            json_str(&existing.display().to_string()),
            incoming.size
        ));
        let mut line = String::new();
        let _ = self.stdin.read_line(&mut line);
        match line.trim() {
            "replace" => Conflict::Replace,
            "skip" => Conflict::Skip,
            "rename" => Conflict::Rename,
            _ => Conflict::Cancel,
        }
    }
}

fn main() -> ExitCode {
    // SAFETY: installing a handler that only sets an atomic flag.
    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as usize);
        libc::signal(libc::SIGTERM, on_signal as *const () as usize);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    let mut cli = Cli { json, last: Instant::now() - std::time::Duration::from_secs(1), stdin: std::io::stdin().lock() };
    match run(&args, &mut cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let kind = match &e {
                Error::Password { wrong: false } => "password_needed",
                Error::Password { wrong: true } => "wrong_password",
                Error::Cancelled => "cancelled",
                Error::Unsupported(_) => "unsupported",
                Error::Format(_) => "damaged",
                Error::Io(..) => "io",
            };
            if json {
                cli.emit(format!("{{\"event\":\"error\",\"kind\":\"{kind}\",\"message\":{}}}", json_str(&e.to_string())));
            } else {
                eprintln!("\npackrat: {e}");
            }
            ExitCode::from(match e {
                Error::Password { .. } => 3,
                Error::Cancelled => 4,
                _ => 1,
            })
        }
    }
}

fn opt<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn password(args: &[String], cli: &mut Cli) -> Option<String> {
    if !args.iter().any(|a| a == "--password-stdin") {
        return None;
    }
    let mut line = String::new();
    let _ = cli.stdin.read_line(&mut line);
    Some(line.trim_end_matches(['\n', '\r']).to_string())
}

/// Positional arguments (not flags, not flag values).
fn positional(args: &[String]) -> Vec<String> {
    let with_value = ["-o", "--overwrite", "--format", "--level", "--only", "--base", "--volume", "--into", "--algo", "--zip-encryption"];
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if with_value.contains(&args[i].as_str()) {
            i += 2;
            continue;
        }
        if !args[i].starts_with("--") && args[i] != "-o" {
            out.push(args[i].clone());
        }
        i += 1;
    }
    out
}

fn summary_json(s: &Summary, dest: Option<&Path>) -> String {
    let refused: Vec<String> = s.refused.iter().map(|r| json_str(r)).collect();
    format!(
        "{{\"event\":\"done\",\"files\":{},\"dirs\":{},\"bytes\":{},\"skipped\":{},\"refused\":[{}]{}}}",
        s.files,
        s.dirs,
        s.bytes,
        s.skipped,
        refused.join(","),
        dest.map(|d| format!(",\"dest\":{}", json_str(&d.display().to_string()))).unwrap_or_default()
    )
}

fn run(args: &[String], cli: &mut Cli) -> Result<(), Error> {
    let Some(cmd) = args.first() else {
        eprintln!("{USAGE}");
        return Err(Error::Unsupported("no command".into()));
    };
    let pos = positional(&args[1..]);
    let archive = pos.first().map(PathBuf::from).ok_or_else(|| {
        eprintln!("{USAGE}");
        Error::Unsupported("missing archive".into())
    })?;
    match cmd.as_str() {
        "hash" | "h" => {
            let spec = opt(args, "--algo").unwrap_or("sha256");
            let algos: Vec<Algo> = if spec.eq_ignore_ascii_case("all") || spec == "*" {
                Algo::ALL.to_vec()
            } else {
                spec.split(',').map(|a| Algo::parse(a).ok_or_else(|| Error::Unsupported(format!("checksum {a}")))).collect::<Result<_, _>>()?
            };
            let inputs: Vec<PathBuf> = pos.iter().map(PathBuf::from).collect();
            let json = cli.json;
            let mut lines: Vec<String> = Vec::new();
            let mut count = 0u64;
            packrat_core::checksums(&inputs, &algos, cli, &mut |f| {
                count += 1;
                if json {
                    let sums: Vec<String> = f.sums.iter().map(|(a, h)| format!("{}:{}", json_str(a.name()), json_str(h))).collect();
                    lines.push(format!(
                        "{{\"event\":\"hash\",\"name\":{},\"path\":{},\"size\":{},\"sums\":{{{}}}}}",
                        json_str(&f.name),
                        json_str(&f.path.display().to_string()),
                        f.size,
                        sums.join(",")
                    ));
                } else if algos.len() == 1 {
                    lines.push(format!("{}  {}", f.sums[0].1, f.name)); // like shasum
                } else {
                    for (a, h) in &f.sums {
                        lines.push(format!("{:<8} {}  {}", a.name(), h, f.name));
                    }
                }
                // printed right away (progress lines may come in between, which is fine)
                if !json && unsafe { libc::isatty(2) } == 1 {
                    eprint!("\r\x1b[2K"); // clear the progress line
                }
                let mut out = std::io::stdout().lock();
                for l in lines.drain(..) {
                    let _ = writeln!(out, "{l}");
                }
                let _ = out.flush();
            })?;
            if json {
                cli.emit(format!("{{\"event\":\"done\",\"files\":{count}}}"));
            }
            Ok(())
        }
        "list" | "l" => {
            let pw = password(args, cli);
            let entries = packrat_core::list(&archive, pw.as_deref())?;
            for e in &entries {
                if cli.json {
                    let mtime = e.modified.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
                    cli.emit(format!(
                        "{{\"event\":\"entry\",\"name\":{},\"dir\":{},\"symlink\":{},\"size\":{},\"packed\":{},\"mtime\":{mtime},\"encrypted\":{}}}",
                        json_str(&e.name), e.is_dir, e.is_symlink, e.size, e.packed, e.encrypted
                    ));
                } else {
                    println!("{:>12} {:>12} {}{}", e.size, e.packed, e.name, if e.is_dir && !e.name.ends_with('/') { "/" } else { "" });
                }
            }
            if cli.json {
                let f = packrat_core::detect(&archive)?;
                cli.emit(format!("{{\"event\":\"done\",\"format\":{},\"count\":{}}}", json_str(f.name()), entries.len()));
            }
            Ok(())
        }
        "test" | "t" => {
            let pw = password(args, cli);
            let s = packrat_core::test(&archive, pw.as_deref(), cli)?;
            if cli.json {
                cli.emit(summary_json(&s, None));
            } else {
                eprintln!("\rOK: {} files, {} bytes, everything intact", s.files, s.bytes);
            }
            Ok(())
        }
        "extract" | "x" | "e" => {
            let pw = password(args, cli);
            let archive = packrat_core::first_volume(&archive);
            let parent = archive.parent().filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
            packrat_core::detect(&archive)?;
            let dest = if let Some(o) = opt(args, "-o") {
                Some(PathBuf::from(o))
            } else if args.iter().any(|a| a == "--here") {
                Some(parent)
            } else {
                None // "Extract to name/"
            };
            let overwrite = match opt(args, "--overwrite").unwrap_or(if cli.json { "ask" } else { "rename" }) {
                "replace" => Overwrite::Replace,
                "skip" => Overwrite::Skip,
                "rename" => Overwrite::Rename,
                _ => Overwrite::Ask,
            };
            // --only NAME (repeatable): just these items; --base FOLDER: names relative to it
            let only: Vec<String> = args.windows(2).filter(|w| w[0] == "--only").map(|w| w[1].clone()).collect();
            let base = opt(args, "--base").map(str::to_string);
            let opts = ExtractOptions { password: pw, overwrite, mac_extras: !args.iter().any(|a| a == "--no-mac-extras"), only, base, ..Default::default() };
            let (s, dest) = match dest {
                Some(d) => (packrat_core::extract(&archive, &d, &opts, cli)?, d),
                None => packrat_core::extract_to_folder(&archive, !args.iter().any(|a| a == "--plain-folder"), &opts, cli)?,
            };
            if cli.json {
                cli.emit(summary_json(&s, Some(&dest)));
            } else {
                eprintln!("\rExtracted {} files ({} bytes) to {}", s.files, s.bytes, dest.display());
                for r in &s.refused {
                    eprintln!("  refused unsafe path: {r}");
                }
            }
            Ok(())
        }
        "add" | "a" => {
            let inputs: Vec<PathBuf> = pos[1..].iter().map(PathBuf::from).collect();
            if inputs.is_empty() {
                eprintln!("{USAGE}");
                return Err(Error::Unsupported("nothing to add".into()));
            }
            let format = match opt(args, "--format") {
                Some(f) => Format::parse(f).ok_or_else(|| Error::Unsupported(format!("format {f}")))?,
                None => {
                    let n = archive.to_string_lossy().to_ascii_lowercase();
                    [
                        ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz4", ".tar.lzma", ".tar.lz", ".tar.br", ".tar", ".7z", ".zip", ".cbz",
                        ".cb7", ".cbt", ".gz", ".bz2", ".xz", ".zst", ".lz4", ".lzma", ".lz", ".br",
                    ]
                        .iter()
                        .find(|e| n.ends_with(*e))
                        .and_then(|e| Format::parse(e))
                        .unwrap_or(Format::Zip)
                }
            };
            let level = opt(args, "--level").and_then(|l| l.parse().ok()).unwrap_or(5);
            let volume_size = match opt(args, "--volume") {
                Some(v) => Some(packrat_core::parse_size(v).ok_or_else(|| Error::Unsupported(format!("piece size {v} (use e.g. 100M, at least 1K)")))?),
                None => None,
            };
            let pw = password(args, cli);
            let opts = CreateOptions {
                format,
                level,
                password: pw,
                encrypt_names: args.iter().any(|a| a == "--encrypt-names"),
                zip_crypto: match opt(args, "--zip-encryption") {
                    None | Some("aes256") | Some("aes") => false,
                    Some("zipcrypto") => true,
                    Some(o) => return Err(Error::Unsupported(format!("--zip-encryption {o} (use aes256 or zipcrypto)"))),
                },
                skip_mac_junk: !args.iter().any(|a| a == "--keep-mac-files"),
                volume_size,
                into: opt(args, "--into").map(str::to_string),
            };
            let existing = archive.exists();
            if existing && volume_size.is_some() {
                return Err(Error::Unsupported("cutting an existing archive into pieces (make a new one)".into()));
            }
            let files = if existing {
                packrat_core::add(&archive, &inputs, &opts, cli)?
            } else {
                packrat_core::create(&archive, &inputs, &opts, cli)?
            };
            let size: u64 = files.iter().filter_map(|f| std::fs::metadata(f).ok()).map(|m| m.len()).sum();
            let updated = existing;
            if cli.json {
                let list: Vec<String> = files.iter().map(|f| json_str(&f.display().to_string())).collect();
                cli.emit(format!(
                    "{{\"event\":\"done\",\"archive\":{},\"size\":{size},\"updated\":{updated},\"files\":[{}]}}",
                    json_str(&files[0].display().to_string()),
                    list.join(",")
                ));
            } else if files.len() > 1 {
                eprintln!("\rCreated {} pieces ({} bytes, {}): {} …", files.len(), size, format.name(), files[0].display());
            } else {
                eprintln!("\r{} {} ({} bytes)", if updated { "Updated" } else { "Created" }, archive.display(), size);
            }
            Ok(())
        }
        _ => {
            eprintln!("{USAGE}");
            Err(Error::Unsupported(format!("command {cmd}")))
        }
    }
}
