// SPDX-License-Identifier: MIT
// This helper's own code is MIT (not GPL) so it can be combined with the unRAR source, whose licence is not
// GPL-compatible. PackRat itself (GPL-3.0-or-later) never links it: it runs it as a separate program.
//! packrat-unrar — PackRat's separate RAR helper. EXTRACTS ONLY (RAR archives are never created).
//! This program includes the unRAR source code by Alexander Roshal (unRAR licence, see
//! UNRAR-LICENSE.txt): "UnRAR source code may be used in any software to handle RAR archives
//! without limitations free of charge, but cannot be used to develop RAR (WinRAR) compatible
//! archiver and to re-create RAR compression algorithm, which is proprietary. Distribution of
//! modified UnRAR source code in separate form or as a part of other software is permitted,
//! provided that full text of this paragraph, starting from "UnRAR source code" words, is
//! included in license, or in documentation if license is not available, and in source code
//! comments of resulting package."
//!
//!   packrat-unrar list    <archive> [--password-stdin]
//!   packrat-unrar test    <archive> [--password-stdin]
//!   packrat-unrar extract <archive> <work-folder> [--password-stdin]
//! extract writes item number i to <work-folder>/<i> (never to a name taken from the archive);
//! PackRat moves each item into place itself. Output: one JSON object per line.

use serde_json::json;
use std::io::BufRead;
use std::path::PathBuf;
use std::process::ExitCode;
use unrar::error::{Code, UnrarError};
use unrar::Archive;

fn fail(e: &UnrarError) -> ExitCode {
    let kind = match e.code {
        Code::MissingPassword => "password_needed",
        Code::BadPassword => "wrong_password",
        Code::BadData | Code::BadArchive | Code::UnknownFormat | Code::EOpen => "damaged",
        _ => "io",
    };
    println!("{}", json!({"event": "error", "kind": kind, "message": e.to_string()}));
    ExitCode::from(1)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let pos: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let (Some(cmd), Some(archive)) = (pos.first(), pos.get(1)) else {
        eprintln!("usage: packrat-unrar list|test|extract <archive> [<work-folder>] [--password-stdin]");
        return ExitCode::from(2);
    };
    let password = if args.iter().any(|a| a == "--password-stdin") {
        let mut l = String::new();
        let _ = std::io::stdin().lock().read_line(&mut l);
        Some(l.trim_end_matches(['\n', '\r']).to_string())
    } else {
        None
    };
    let open = || match &password {
        Some(p) => Archive::with_password(archive.as_str(), p.as_str()),
        None => Archive::new(archive.as_str()),
    };
    let header = |h: &unrar::FileHeader, i: usize| {
        json!({"event": "entry", "i": i, "name": h.filename.to_string_lossy(), "dir": h.is_directory(),
               "size": h.unpacked_size, "encrypted": h.is_encrypted(), "dostime": h.file_time, "attr": h.file_attr})
    };
    match cmd.as_str() {
        "list" => {
            let entries = match open().open_for_listing() {
                Ok(e) => e,
                Err(e) => return fail(&e),
            };
            for (i, h) in entries.enumerate() {
                match h {
                    Ok(h) => println!("{}", header(&h, i)),
                    Err(e) => return fail(&e),
                }
            }
        }
        "test" | "extract" => {
            let work = pos.get(2).map(PathBuf::from);
            if cmd.as_str() == "extract" && work.is_none() {
                eprintln!("extract needs a work folder");
                return ExitCode::from(2);
            }
            let mut a = match open().open_for_processing() {
                Ok(a) => a,
                Err(e) => return fail(&e),
            };
            let mut i = 0;
            loop {
                let f = match a.read_header() {
                    Ok(Some(f)) => f,
                    Ok(None) => break,
                    Err(e) => return fail(&e),
                };
                let line = header(f.entry(), i);
                let is_dir = f.entry().is_directory();
                let next = if is_dir {
                    f.skip()
                } else if let Some(w) = &work {
                    f.extract_to(w.join(i.to_string()))
                } else {
                    f.test()
                };
                match next {
                    Ok(n) => a = n,
                    Err(e) => return fail(&e),
                }
                println!("{line}");
                i += 1;
            }
        }
        _ => {
            eprintln!("unknown command {cmd}");
            return ExitCode::from(2);
        }
    }
    println!("{}", json!({"event": "done"}));
    ExitCode::SUCCESS
}
