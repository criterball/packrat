// SPDX-License-Identifier: GPL-3.0-or-later
// What PackRat can be asked to do, and how each job runs (one at a time, each with a progress window).
import Cocoa

enum Action: String {
    case extractHere = "extract-here"
    case extractToFolder = "extract-to"
    case extractChoose = "extract-ask"
    case test = "test"
    case addDialog = "add"
    case addZip = "add-zip"
    case add7z = "add-7z"
    case addDefault = "add-default" // Finder's one quick-add item: the default format (a= says which)
    case open = "open" // Open With: extract to a folder next to the archive
    case openArchive = "open-archive" // the archive browser
    case checksum = "checksum" // CRC/SHA of the files (off unless switched on in Settings)
}

/// Part of an archive to extract (archive browser), and what to do afterwards.
struct Selection {
    var only: [String] = []
    var base: String? = nil
    var password: String? = nil
    /// Open this file (relative to the destination) when done.
    var openAfter: String? = nil
}

/// Settings for a new archive (the "Add to archive" window).
struct AddSettings {
    var archive: URL
    var format: String = "zip"
    var level: Int = 5
    var password: String? = nil
    var encryptNames = false
    /// ZIP password with ZipCrypto (opens everywhere, weak) instead of AES-256.
    var zipCrypto = false
    var keepMacFiles = false
    /// Cut into pieces of this size ("100M"); new archives only.
    var volume: String? = nil
    /// Adding to an existing archive: into this folder of it.
    var into: String? = nil
    /// Called after it worked (the archive browser reloads).
    var after: (() -> Void)? = nil
}

enum Job {
    case extract(URL, dest: Dest, Selection = Selection())
    case test(URL)
    case add([URL], AddSettings)
    /// `algo`: "sha256", "crc32,sha1", "all", …
    case checksum([URL], algo: String)

    enum Dest {
        case here
        case toFolder
        case folder(URL)
    }

    var title: String {
        switch self {
        case .extract(let a, _, _): return "Extracting \u{201C}\(a.lastPathComponent)\u{201D}"
        case .test(let a): return "Testing \u{201C}\(a.lastPathComponent)\u{201D}"
        case .checksum(let f, _): return "Calculating checksums of " + (f.count == 1 ? "\u{201C}\(f[0].lastPathComponent)\u{201D}" : "\(f.count) items")
        case .add(_, let s):
            return FileManager.default.fileExists(atPath: s.archive.path)
                ? "Adding to \u{201C}\(s.archive.lastPathComponent)\u{201D}" : "Creating \u{201C}\(s.archive.lastPathComponent)\u{201D}"
        }
    }
}

/// Archive name suggestions, as 7-Zip makes them: one item -> its name (a file without its
/// extension), several items -> their folder's name.
func suggestedBase(_ items: [URL]) -> String {
    guard let first = items.first else { return "Archive" }
    if items.count > 1 { return first.deletingLastPathComponent().lastPathComponent }
    var isDir: ObjCBool = false
    FileManager.default.fileExists(atPath: first.path, isDirectory: &isDir)
    return isDir.boolValue ? first.lastPathComponent : first.deletingPathExtension().lastPathComponent
}

/// "Photos.zip" -> "Photos 2.zip" if it (or its first piece "Photos.zip.001") exists: the
/// one-click "Add to" items never change an existing archive.
func freeURL(_ u: URL) -> URL {
    func taken(_ c: URL) -> Bool {
        FileManager.default.fileExists(atPath: c.path) || FileManager.default.fileExists(atPath: c.path + ".001")
    }
    if !taken(u) { return u }
    let dir = u.deletingLastPathComponent()
    let name = u.lastPathComponent
    // keep double extensions like .tar.gz together
    let exts = [".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz4", ".tar.lzma", ".tar.lz", ".tar.br"]
    let ext = exts.first { name.lowercased().hasSuffix($0) } ?? (u.pathExtension.isEmpty ? "" : "." + u.pathExtension)
    let stem = String(name.dropLast(ext.count))
    for n in 2... {
        let c = dir.appendingPathComponent("\(stem) \(n)\(ext)")
        if !taken(c) { return c }
    }
    return u
}

let archiveExtensions = ["zip", "7z", "tar", "gz", "tgz", "bz2", "tbz", "tbz2", "xz", "txz", "zst", "tzst", "rar",
                         "lz4", "tlz4", "lzma", "tlzma", "lz", "tlz", "br", "z", "taz",
                         // extract only: Unix/Linux/Windows containers, disk images, installers, self-extracting programs
                         "cpio", "a", "ar", "deb", "rpm", "cab", "lzh", "lha", "exe", "dmg", "iso", "cdr", "sparseimage", "toast", "pkg", "mpkg", "xar",
                         // the same formats under other names: comic books, Java/Android/iOS apps, add-ons, e-books
                         "cbz", "cbr", "cb7", "cbt", "jar", "apk", "ipa", "xpi", "epub"]

/// A piece of a split archive: "name.7z.001", "name.zip.002", …
func isPiece(_ u: URL) -> Bool {
    let e = u.pathExtension
    return e.count >= 3 && e.allSatisfy(\.isASCII) && e.allSatisfy(\.isNumber)
        && archiveExtensions.contains(u.deletingPathExtension().pathExtension.lowercased())
}

func isArchive(_ u: URL) -> Bool {
    archiveExtensions.contains(u.pathExtension.lowercased()) || isPiece(u)
}

/// The archives among `urls`, each split archive once (as its first piece, which stands for all).
func archivesIn(_ urls: [URL]) -> [URL] {
    var seen = Set<String>()
    var out: [URL] = []
    for u in urls where isArchive(u) {
        var a = u
        if isPiece(u) {
            let digits = u.pathExtension.count
            a = u.deletingPathExtension().appendingPathExtension(String(repeating: "0", count: digits - 1) + "1")
        }
        if seen.insert(a.path).inserted { out.append(a) }
    }
    return out
}

/// Runs one job: progress window, questions, errors.
final class JobRunner {
    let job: Job
    private var run: EngineRun?
    private var window: ProgressWindow?
    private var password: String?
    private var conflictChoice: String? // "replace"/"skip"/"rename" for all remaining
    private var cancelled = false
    private var started = Date()
    var finished: (() -> Void)?

    init(_ job: Job) {
        self.job = job
        if case .add(_, let s) = job { password = s.password }
        if case .extract(_, _, let sel) = job { password = sel.password }
    }

    func start() {
        window = ProgressWindow(title: job.title) { [weak self] in
            self?.cancelled = true
            self?.run?.cancel()
        }
        window?.show()
        launch()
    }

    private func args() -> [String] {
        switch job {
        case .extract(let a, let dest, let sel):
            var x = ["extract", a.path, "--overwrite", "ask"]
            for o in sel.only { x += ["--only", o] }
            if let b = sel.base { x += ["--base", b] }
            if !Settings.restoreMacExtras { x.append("--no-mac-extras") }
            switch dest {
            case .here: x.append("--here")
            case .toFolder:
                x.append("--to-folder")
                if !Settings.smartExtract { x.append("--plain-folder") }
            case .folder(let f): x += ["-o", f.path]
            }
            return x
        case .test(let a):
            return ["test", a.path]
        case .checksum(let files, let algo):
            return ["hash"] + files.map { $0.path } + ["--algo", algo]
        case .add(let inputs, let s):
            var x = ["add", s.archive.path] + inputs.map { $0.path } + ["--format", s.format, "--level", String(s.level)]
            if s.encryptNames { x.append("--encrypt-names") }
            if s.zipCrypto { x += ["--zip-encryption", "zipcrypto"] }
            if s.keepMacFiles { x.append("--keep-mac-files") }
            if let v = s.volume { x += ["--volume", v] }
            if let i = s.into { x += ["--into", i] }
            return x
        }
    }

    private func launch() {
        started = Date()
        let r = EngineRun(args(), password: password)
        run = r
        r.onEvent = { [weak self] e in self?.event(e) }
        r.onExit = { [weak self] status, stderr in self?.exited(status, stderr) }
        do { try r.start() } catch {
            fail("PackRat could not start its engine: \(error.localizedDescription)")
        }
    }

    private var lastError: EngineEvent?
    private var result: EngineEvent?
    private var hashes: [ChecksumWindow.Result] = []

    private func event(_ e: EngineEvent) {
        switch e["event"] as? String {
        case "progress":
            let done = (e["done"] as? NSNumber)?.doubleValue ?? 0
            let total = (e["total"] as? NSNumber)?.doubleValue ?? 0
            window?.update(fraction: total > 0 ? done / total : 0, name: e["name"] as? String ?? "", started: started)
        case "conflict":
            if let all = conflictChoice {
                run?.answer(all)
                return
            }
            let (answer, forAll) = Dialogs.conflict(path: e["path"] as? String ?? "",
                                                   existing: (e["existing_size"] as? NSNumber)?.int64Value ?? 0,
                                                   incoming: (e["incoming_size"] as? NSNumber)?.int64Value ?? 0)
            if forAll && answer != "cancel" { conflictChoice = answer }
            if answer == "cancel" { cancelled = true }
            run?.answer(answer)
        case "hash":
            let sums = (e["sums"] as? [String: String] ?? [:]).sorted { a, b in
                (checksumAlgos.firstIndex { $0.1 == a.key } ?? 9) < (checksumAlgos.firstIndex { $0.1 == b.key } ?? 9)
            }.map { ($0.key, $0.value) }
            hashes.append(.init(name: e["name"] as? String ?? "", path: e["path"] as? String ?? "",
                                size: (e["size"] as? NSNumber)?.int64Value ?? 0, sums: sums))
        case "error":
            lastError = e
        case "done":
            result = e
        default:
            break
        }
    }

    private func exited(_ status: Int32, _ stderr: String) {
        run = nil
        if status == 0 {
            window?.close()
            if let refused = result?["refused"] as? [String], !refused.isEmpty {
                Dialogs.info("Some items were not extracted",
                             "\(refused.count) item(s) had unsafe names (for example \u{201C}../\u{201D} or a path outside the folder) and were skipped for your safety:\n\n" + refused.prefix(8).joined(separator: "\n"))
            }
            if case .extract(_, .folder(let d), let sel) = job, let f = sel.openAfter {
                NSWorkspace.shared.open(d.appendingPathComponent(f))
            }
            if case .add(_, let s) = job { s.after?() }
            if case .checksum = job {
                if hashes.isEmpty {
                    Dialogs.info("No files", "There were no files to calculate checksums of (folders are looked into; links are not followed).")
                } else {
                    (NSApp.delegate as? AppDelegate)?.showChecksums(hashes)
                }
            }
            if case .test(let a) = job {
                let files = (result?["files"] as? NSNumber)?.intValue ?? 0
                Dialogs.info("No errors", "\u{201C}\(a.lastPathComponent)\u{201D} is intact: \(files) file(s) checked.")
            }
            done()
            return
        }
        let kind = lastError?["kind"] as? String ?? ""
        let message = lastError?["message"] as? String ?? stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        if kind == "password_needed" || kind == "wrong_password" {
            window?.hide()
            let name: String = {
                switch job {
                case .extract(let a, _, _), .test(let a): return a.lastPathComponent
                case .add(_, let s): return s.archive.lastPathComponent
                case .checksum(let f, _): return f.first?.lastPathComponent ?? ""
                }
            }()
            if let pw = Dialogs.password(archive: name, wrong: kind == "wrong_password") {
                password = pw
                window?.show()
                launch()
                return
            }
            window?.close()
            done()
            return
        }
        window?.close()
        if kind != "cancelled" && !cancelled {
            fail(message.isEmpty ? "The engine stopped unexpectedly (\(status))." : message)
        }
        done()
    }

    private func fail(_ message: String) {
        Dialogs.error(job.title.replacingOccurrences(of: "Extracting", with: "Could not extract")
            .replacingOccurrences(of: "Testing", with: "Could not test")
            .replacingOccurrences(of: "Creating", with: "Could not create")
            .replacingOccurrences(of: "Adding to", with: "Could not add to")
            .replacingOccurrences(of: "Calculating checksums of", with: "Could not calculate checksums of"), message)
    }

    private func done() {
        finished?()
    }
}
