// SPDX-License-Identifier: GPL-3.0-or-later
// Checksum results (CRC-32, CRC-64, SHA-1, SHA-256, SHA-512), with Copy, Save and a field to paste
// an expected checksum (for example from a download page) and see whether a file matches.
// The Finder items for this are off by default: Settings › "Checksums in the Finder menu".
import Cocoa

/// The algorithms offered, as the engine names them ("--algo" value, shown name).
let checksumAlgos: [(String, String)] = [("crc32", "CRC-32"), ("crc64", "CRC-64"), ("sha1", "SHA-1"), ("sha256", "SHA-256"), ("sha512", "SHA-512")]

/// Tells the Finder menu (a sandboxed extension that cannot read PackRat's settings) whether to
/// show its Checksum items and which format its quick "Add to name.zip" item uses. It remembers
/// the last answers.
func broadcastChecksumMenu() {
    let c = DistributedNotificationCenter.default()
    c.postNotificationName(NSNotification.Name("org.packrat.PackRat.checksumMenu"), object: Settings.checksumMenu ? "on" : "off",
                           userInfo: nil, deliverImmediately: true)
    c.postNotificationName(NSNotification.Name("org.packrat.PackRat.defaultFormat"), object: Settings.defaultFormat,
                           userInfo: nil, deliverImmediately: true)
}

final class ChecksumWindow: ThemedWindow, NSTextFieldDelegate {
    struct Result {
        let name: String
        let path: String
        let size: Int64
        let sums: [(String, String)] // (shown algorithm name, hex)
    }

    private let results: [Result]
    private let single: Bool
    private let text = NSTextView()
    private let compare = NSTextField()
    private let verdict = label("", size: 13, bold: true)

    init(results: [Result]) {
        self.results = results
        self.single = (results.first?.sums.count ?? 0) == 1
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 720, height: 420), styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        super.init(window: w)
        let algo = single ? results.first?.sums.first?.0 ?? "" : "Checksums"
        w.title = results.count == 1 ? "\(algo) \u{2014} \(results[0].name)" : "\(algo) \u{2014} \(results.count) files"
        w.isReleasedWhenClosed = false
        w.minSize = NSSize(width: 480, height: 260)

        text.isEditable = false
        text.isSelectable = true
        text.font = NSFont.monospacedSystemFont(ofSize: 12.5, weight: .regular)
        text.string = report()
        text.textContainerInset = NSSize(width: 6, height: 6)
        text.isHorizontallyResizable = true
        text.textContainer?.widthTracksTextView = false
        text.textContainer?.containerSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        text.autoresizingMask = [.width]
        let scroll = NSScrollView()
        scroll.documentView = text
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true

        compare.placeholderString = "Paste a checksum to compare (for example from a download page)"
        compare.delegate = self
        let copy = NSButton(title: "Copy", target: self, action: #selector(copyAll))
        let save = NSButton(title: "Save\u{2026}", target: self, action: #selector(saveAs))
        let close = NSButton(title: "Close", target: self, action: #selector(closeWindow))
        close.keyEquivalent = "\u{1b}"
        let buttons = NSStackView(views: [copy, save, NSView(), close])
        let compareRow = NSStackView(views: [label("Compare:"), compare])
        let stack = NSStackView(views: [scroll, compareRow, verdict, buttons])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 12, left: 14, bottom: 12, right: 14)
        for v in [scroll, compareRow, buttons] {
            v.translatesAutoresizingMaskIntoConstraints = false
            v.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -28).isActive = true
        }
        scroll.setContentHuggingPriority(.defaultLow, for: .vertical)
        w.contentView = stack
        Themer.apply(w, resize: false)
        text.font = NSFont.monospacedSystemFont(ofSize: Themer.font(nil, base: 12.5, theme: Theme.current).pointSize, weight: .regular)
        w.center()
    }

    /// One algorithm: "hex  name" lines, the format shasum -c reads. Several: a block per file.
    private func report() -> String {
        if single {
            return results.map { "\($0.sums[0].1)  \($0.name)" }.joined(separator: "\n") + "\n"
        }
        let width = results.flatMap { $0.sums.map { $0.0.count } }.max() ?? 7
        return results.map { r in
            "\(r.name)  (\(formatBytes(r.size)))\n" + r.sums.map { "  \($0.0.padding(toLength: width, withPad: " ", startingAt: 0))  \($0.1)" }.joined(separator: "\n")
        }.joined(separator: "\n\n") + "\n"
    }

    func show() {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func controlTextDidChange(_ n: Notification) {
        let want = compare.stringValue.lowercased().filter { $0.isHexDigit }
        guard !want.isEmpty else {
            verdict.stringValue = ""
            return
        }
        for r in results {
            for (algo, hex) in r.sums where hex == want {
                verdict.stringValue = "\u{2713} Matches the \(algo) of \u{201C}\(r.name)\u{201D}"
                verdict.textColor = .systemGreen
                return
            }
        }
        let lengths = Set(results.flatMap { $0.sums.map { $0.1.count } })
        verdict.stringValue = lengths.contains(want.count) ? "\u{2717} No match: none of these files has this checksum" : "\u{2026} Not a complete checksum yet (\(want.count) characters)"
        verdict.textColor = lengths.contains(want.count) ? .systemRed : .secondaryLabelColor
    }

    @objc private func copyAll() {
        let pb = NSPasteboard.general
        pb.clearContents()
        // one file, one algorithm: just the checksum
        pb.setString(results.count == 1 && single ? results[0].sums[0].1 : text.string, forType: .string)
    }

    @objc private func saveAs() {
        let p = NSSavePanel()
        let algo = single ? (results.first?.sums.first?.0 ?? "").lowercased().replacingOccurrences(of: "-", with: "") : "checksums.txt"
        p.nameFieldStringValue = single ? (results.count == 1 ? results[0].name.components(separatedBy: "/").last! : "checksums") + "." + algo : algo
        if let first = results.first { p.directoryURL = URL(fileURLWithPath: first.path).deletingLastPathComponent() }
        guard p.runModal() == .OK, let u = p.url else { return }
        do { try text.string.write(to: u, atomically: true, encoding: .utf8) } catch {
            Dialogs.error("Could not save", error.localizedDescription)
        }
    }

    @objc private func closeWindow() { window.close() }
}
