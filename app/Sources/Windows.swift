// SPDX-License-Identifier: GPL-3.0-or-later
// PackRat's windows: progress, the "Add to archive" window, questions and messages.
import Cocoa

/// A text label. `wrap`: break into several lines at this width instead of running on.
func label(_ s: String, size: CGFloat = 13, bold: Bool = false, color: NSColor = .labelColor, wrap: CGFloat? = nil) -> NSTextField {
    let l = wrap == nil ? NSTextField(labelWithString: s) : NSTextField(wrappingLabelWithString: s)
    if let w = wrap {
        l.preferredMaxLayoutWidth = w
        l.widthAnchor.constraint(lessThanOrEqualToConstant: w).isActive = true
    } else {
        // A long name (a file being compressed, a long archive name) is shortened in the middle
        // ("Holiday…Photos.zip") instead of widening the window past the screen: below the
        // window's own size priority (500), so the window wins.
        l.lineBreakMode = .byTruncatingMiddle
        l.setContentCompressionResistancePriority(NSLayoutConstraint.Priority(490), for: .horizontal)
    }
    l.font = bold ? .boldSystemFont(ofSize: size) : .systemFont(ofSize: size)
    l.textColor = color
    if color == .secondaryLabelColor { l.identifier = secondaryID }
    if color == .systemRed { l.identifier = keepColorID }
    return l
}

func formatBytes(_ n: Int64) -> String {
    ByteCountFormatter.string(fromByteCount: n, countStyle: .file)
}

// MARK: progress

final class ProgressWindow: ThemedWindow, NSWindowDelegate {
    private let file = label("Preparing…", size: 13, color: .secondaryLabelColor)
    private let bar = NSProgressIndicator()
    private let time = label("", size: 12.5, color: .secondaryLabelColor)
    private let onCancel: () -> Void

    init(title: String, onCancel: @escaping () -> Void) {
        self.onCancel = onCancel
        super.init(window: NSWindow(contentRect: NSRect(x: 0, y: 0, width: 460, height: 130), styleMask: [.titled, .closable], backing: .buffered, defer: false))
        window.title = appTitle
        window.isReleasedWhenClosed = false
        window.delegate = self
        let head = label(title, size: 13, bold: true)
        head.lineBreakMode = .byTruncatingMiddle
        file.lineBreakMode = .byTruncatingMiddle
        bar.isIndeterminate = false
        bar.minValue = 0
        bar.maxValue = 1
        bar.controlSize = .regular
        let cancel = NSButton(title: "Cancel", target: self, action: #selector(cancelPressed))
        cancel.keyEquivalent = "\u{1b}"
        let row = NSStackView(views: [time, NSView(), cancel])
        row.orientation = .horizontal
        let stack = NSStackView(views: [head, bar, file, row])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 8
        stack.edgeInsets = NSEdgeInsets(top: 16, left: 20, bottom: 14, right: 20)
        for v in [head, bar, file, row] {
            v.translatesAutoresizingMaskIntoConstraints = false
            v.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -40).isActive = true
        }
        window.contentView = stack
        Themer.apply(window)
        window.center()
    }

    func show() {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func hide() { window.orderOut(nil) }
    func close() { window.close() }

    func update(fraction: Double, name: String, started: Date) {
        bar.doubleValue = fraction
        if !name.isEmpty { file.stringValue = name }
        let elapsed = Date().timeIntervalSince(started)
        var t = "Elapsed \(clock(elapsed))"
        if fraction > 0.02 && fraction < 1 && elapsed > 2 {
            t += " · about \(clock(elapsed / fraction - elapsed)) left"
        }
        time.stringValue = t
    }

    private func clock(_ s: Double) -> String {
        let s = Int(s.rounded())
        return s >= 3600 ? String(format: "%d:%02d:%02d", s / 3600, s / 60 % 60, s % 60) : String(format: "%d:%02d", s / 60, s % 60)
    }

    @objc private func cancelPressed() { onCancel() }
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        onCancel()
        return false
    }
}

// MARK: questions and messages

enum Dialogs {
    /// Returns ("replace" | "skip" | "rename" | "cancel", apply to all remaining).
    static func conflict(path: String, existing: Int64, incoming: Int64) -> (String, Bool) {
        let a = conflictAlert(path: path, existing: existing, incoming: incoming)
        NSApp.activate(ignoringOtherApps: true)
        a.layout()
        Themer.applyColors(a.window)
        let r = a.runModal()
        let forAll = a.suppressionButton?.state == .on
        switch r {
        case .alertFirstButtonReturn: return ("replace", forAll)
        case .alertSecondButtonReturn: return ("rename", forAll)
        case .alertThirdButtonReturn: return ("skip", forAll)
        default: return ("cancel", false)
        }
    }

    static func conflictAlert(path: String, existing: Int64, incoming: Int64) -> NSAlert {
        let a = NSAlert()
        let name = (path as NSString).lastPathComponent
        a.messageText = "\u{201C}\(name)\u{201D} already exists"
        a.informativeText = "In \u{201C}\((path as NSString).deletingLastPathComponent)\u{201D}.\n\nExisting file: \(formatBytes(existing))\nFile in the archive: \(formatBytes(incoming))"
        a.addButton(withTitle: "Replace")
        a.addButton(withTitle: "Keep Both")
        a.addButton(withTitle: "Skip")
        a.addButton(withTitle: "Stop")
        a.showsSuppressionButton = true
        a.suppressionButton?.title = "Do this for all remaining files"
        return a
    }

    static func password(archive: String, wrong: Bool) -> String? {
        let a = passwordAlert(archive: archive, wrong: wrong)
        NSApp.activate(ignoringOtherApps: true)
        a.layout()
        Themer.applyColors(a.window)
        a.window.initialFirstResponder = a.accessoryView
        return a.runModal() == .alertFirstButtonReturn ? (a.accessoryView as? NSSecureTextField)?.stringValue : nil
    }

    static func passwordAlert(archive: String, wrong: Bool) -> NSAlert {
        let a = NSAlert()
        a.messageText = wrong ? "Wrong password" : "Enter password"
        a.informativeText = wrong
            ? "The password for \u{201C}\(archive)\u{201D} is not correct (or the archive is damaged). Try again:"
            : "\u{201C}\(archive)\u{201D} is protected by a password."
        let f = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        f.placeholderString = "Password"
        a.accessoryView = f
        a.addButton(withTitle: "OK")
        a.addButton(withTitle: "Cancel")
        return a
    }

    static func info(_ title: String, _ text: String) {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        NSApp.activate(ignoringOtherApps: true)
        a.layout()
        Themer.applyColors(a.window)
        a.runModal()
    }

    /// A yes/no question; true = the first button.
    static func confirm(_ title: String, _ text: String, ok: String) -> Bool {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        a.addButton(withTitle: ok)
        a.addButton(withTitle: "Cancel")
        NSApp.activate(ignoringOtherApps: true)
        a.layout()
        Themer.applyColors(a.window)
        return a.runModal() == .alertFirstButtonReturn
    }

    static func error(_ title: String, _ text: String) {
        let a = NSAlert()
        a.alertStyle = .warning
        a.messageText = title
        a.informativeText = text
        NSApp.activate(ignoringOtherApps: true)
        a.layout()
        Themer.applyColors(a.window)
        a.runModal()
    }
}

// MARK: "Add to archive"

final class AddWindow: ThemedWindow, NSWindowDelegate, NSTextFieldDelegate, NSComboBoxDelegate {
    private let inputs: [URL]
    private let name = NSTextField()
    private let format = NSPopUpButton()
    private let level = NSPopUpButton()
    private let pw1 = NSSecureTextField()
    private let pw2 = NSSecureTextField()
    private let encryptNames = NSButton(checkboxWithTitle: "Encrypt file names", target: nil, action: nil)
    /// Plain copies of the password fields, shown instead of the dots with "Show password".
    private let plain1 = NSTextField()
    private let plain2 = NSTextField()
    private let showPw = NSButton(checkboxWithTitle: "Show password", target: nil, action: nil)
    private let method = NSPopUpButton()
    private let keepMac = NSButton(checkboxWithTitle: "Include Mac files\n(.DS_Store, ._ files)", target: nil, action: nil)
    private let note = label("", size: 12.5, color: .secondaryLabelColor, wrap: 300)
    private let split = NSComboBox()
    private let existing = label("", size: 12.5, color: .systemOrange, wrap: 300)
    private let ok = NSButton(title: "Create", target: nil, action: nil)
    private var result: AddSettings?
    private var existingRow: NSGridRow?

    static let splits = ["No", "10M", "100M", "650M \u{2014} CD", "700M", "1G", "4092M \u{2014} FAT32 USB stick", "4480M \u{2014} DVD"]

    static let formats: [(String, String)] = [("zip", "ZIP — opens everywhere"), ("7z", "7z — smallest"), ("tar.gz", "tar.gz"),
                                              ("tar.xz", "tar.xz"), ("tar.bz2", "tar.bz2"), ("tar.zst", "tar.zst — fast and small"),
                                              ("tar.lz4", "tar.lz4 — fastest"), ("tar.lz", "tar.lz (lzip)"), ("tar.br", "tar.br (Brotli)"), ("tar", "tar (no compression)")]
    static let levels: [(Int, String)] = [(0, "Store (no compression)"), (1, "Fastest"), (3, "Fast"), (5, "Normal"), (7, "Maximum"), (9, "Ultra")]

    init(inputs: [URL], suggested: String) {
        self.inputs = inputs
        super.init(window: NSWindow(contentRect: NSRect(x: 0, y: 0, width: 520, height: 400), styleMask: [.titled], backing: .buffered, defer: false))
        window.title = "Add to Archive"
        window.isReleasedWhenClosed = false
        window.delegate = self
        name.stringValue = suggested + ".zip"
        for (_, t) in AddWindow.formats { format.addItem(withTitle: t) }
        for (_, t) in AddWindow.levels { level.addItem(withTitle: t) }
        level.selectItem(at: AddWindow.levels.firstIndex { $0.0 == Settings.defaultLevel } ?? 3)
        method.addItems(withTitles: ["AES-256 \u{2014} strong", "ZipCrypto \u{2014} opens everywhere, weak"])
        method.target = self
        method.action = #selector(methodChanged)
        showPw.target = self
        showPw.action = #selector(showPasswordChanged)
        format.selectItem(at: AddWindow.formats.firstIndex { $0.0 == Settings.defaultFormat } ?? 0)
        keepMac.state = Settings.skipMacFiles ? .off : .on
        format.target = self
        format.action = #selector(formatChanged)
        split.addItems(withObjectValues: AddWindow.splits)
        split.stringValue = "No"
        split.numberOfVisibleItems = AddWindow.splits.count
        split.completes = false
        split.delegate = self
        split.toolTip = "Piece size, e.g. 100M or 2G (M = MiB, G = GiB)"
        name.delegate = self
        pw1.placeholderString = "Password (optional)"
        pw2.placeholderString = "Repeat password"
        plain1.placeholderString = pw1.placeholderString
        plain2.placeholderString = pw2.placeholderString
        for f in [pw1, pw2, plain1, plain2] { f.delegate = self }
        plain1.isHidden = true
        plain2.isHidden = true
        let pwRow1 = NSStackView(views: [pw1, plain1])
        let pwRow2 = NSStackView(views: [pw2, plain2])
        let browse = NSButton(title: "Choose…", target: self, action: #selector(choose))
        let nameRow = NSStackView(views: [name, browse])
        let what = inputs.count == 1 ? "\u{201C}\(inputs[0].lastPathComponent)\u{201D}" : "\(inputs.count) items"
        let grid = NSGridView(views: [
            [label("Archive:"), nameRow],
            [NSGridCell.emptyContentView, existing],
            [label("Format:"), format],
            [label("Compression:"), level],
            [label("Split into pieces:"), split],
            [label("Password:"), pwRow1],
            [NSGridCell.emptyContentView, pwRow2],
            [NSGridCell.emptyContentView, showPw],
            [label("Encryption:"), method],
            [NSGridCell.emptyContentView, encryptNames],
            [NSGridCell.emptyContentView, keepMac],
            [NSGridCell.emptyContentView, note],
        ])
        grid.column(at: 0).xPlacement = .trailing
        existingRow = grid.row(at: 1)
        grid.rowSpacing = 9
        grid.columnSpacing = 10
        name.widthAnchor.constraint(equalToConstant: 300).isActive = true
        for f in [pw1, pw2, plain1, plain2] { f.widthAnchor.constraint(equalToConstant: 220).isActive = true }
        split.widthAnchor.constraint(equalToConstant: 220).isActive = true
        ok.target = self
        ok.action = #selector(okPressed)
        ok.keyEquivalent = "\r"
        let cancel = NSButton(title: "Cancel", target: self, action: #selector(cancelPressed))
        cancel.keyEquivalent = "\u{1b}"
        let buttons = NSStackView(views: [NSView(), cancel, ok])
        let stack = NSStackView(views: [label("Compress \(what)", size: 13, bold: true), grid, buttons])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 14
        stack.edgeInsets = NSEdgeInsets(top: 18, left: 20, bottom: 16, right: 20)
        buttons.translatesAutoresizingMaskIntoConstraints = false
        buttons.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -40).isActive = true
        window.contentView = stack
        formatChanged()
        Themer.apply(window)
        window.center()
    }

    private var ext: String { AddWindow.formats[format.indexOfSelectedItem].0 }

    @objc private func formatChanged() {
        // swap the extension in the name
        var n = name.stringValue
        for (e, _) in AddWindow.formats.sorted(by: { $0.0.count > $1.0.count }) where n.lowercased().hasSuffix("." + e) {
            n = String(n.dropLast(e.count + 1))
            break
        }
        name.stringValue = n + "." + ext
        let canEncrypt = ext == "zip" || ext == "7z"
        for f in [pw1, pw2, plain1, plain2] {
            f.isEnabled = canEncrypt
            if !canEncrypt { f.stringValue = "" }
        }
        showPw.isEnabled = canEncrypt
        encryptNames.isEnabled = ext == "7z"
        if ext != "7z" { encryptNames.state = .off }
        // 7z always uses AES-256; only ZIP has a choice
        method.isEnabled = ext == "zip"
        if ext != "zip" { method.selectItem(at: 0) }
        refresh()
    }

    @objc private func methodChanged() { refresh() }

    /// Swap the dots for plain text (and back), keeping what was typed.
    @objc private func showPasswordChanged() {
        let show = showPw.state == .on
        if show {
            plain1.stringValue = pw1.stringValue
            plain2.stringValue = pw2.stringValue
        } else {
            pw1.stringValue = plain1.stringValue
            pw2.stringValue = plain2.stringValue
        }
        pw1.isHidden = show
        pw2.isHidden = show
        plain1.isHidden = !show
        plain2.isHidden = !show
        window.makeFirstResponder(show ? plain1 : pw1)
    }

    private var password1: String { showPw.state == .on ? plain1.stringValue : pw1.stringValue }
    private var password2: String { showPw.state == .on ? plain2.stringValue : pw2.stringValue }
    private var zipCrypto: Bool { ext == "zip" && method.indexOfSelectedItem == 1 }

    /// What the password does in this format, and what it does not.
    private func updateNote() {
        switch ext {
        case "7z":
            note.stringValue = "Passwords use AES-256. Tick \u{201C}Encrypt file names\u{201D} to hide the names as well."
        case "zip" where zipCrypto:
            note.stringValue = "ZipCrypto opens in every zip program, including the ones built into Windows and macOS, but it is weak: it keeps out casual eyes, not experts. File names stay visible (use 7z to hide them)."
        case "zip":
            note.stringValue = "AES-256 is strong, but the zip tools built into Windows and macOS cannot open it (7-Zip, Keka and PackRat can). File names stay visible (use 7z to hide them)."
        default:
            note.stringValue = "This format has no password protection (use ZIP or 7z)."
        }
    }

    func controlTextDidChange(_ n: Notification) { refresh() }
    func comboBoxSelectionDidChange(_ n: Notification) { DispatchQueue.main.async { self.refresh() } }

    private func targetURL() -> URL {
        var target = name.stringValue.trimmingCharacters(in: .whitespaces)
        if !target.hasPrefix("/") {
            target = (inputs.first?.deletingLastPathComponent() ?? URL(fileURLWithPath: NSHomeDirectory())).appendingPathComponent(target).path
        }
        return URL(fileURLWithPath: target)
    }

    /// "100M — …" -> "100M"; "No"/"" -> nil.
    private var splitSize: String? {
        let v = split.stringValue.components(separatedBy: " ").first?.trimmingCharacters(in: .whitespaces) ?? ""
        return v.isEmpty || v.lowercased() == "no" ? nil : v
    }

    /// An existing archive gets the files added (as in 7-Zip); say so before it happens.
    private func refresh() {
        updateNote()
        let u = targetURL()
        let exists = FileManager.default.fileExists(atPath: u.path)
        existingRow?.isHidden = !exists
        existing.stringValue = exists ? "\u{201C}\(u.lastPathComponent)\u{201D} already exists: the files will be added to it (items with the same name are replaced)." : ""
        ok.title = exists ? "Add" : "Create"
        split.isEnabled = !exists
        if exists { split.stringValue = "No" }
        Themer.apply(window, resize: false)
    }

    @objc private func choose() {
        let p = NSSavePanel()
        p.nameFieldStringValue = name.stringValue
        p.directoryURL = inputs.first?.deletingLastPathComponent()
        if p.runModal() == .OK, let u = p.url {
            name.stringValue = u.path
        }
    }

    @objc private func okPressed() {
        if password1 != password2 {
            Dialogs.error("The passwords do not match", "Type the same password in both fields.")
            return
        }
        let target = targetURL()
        if let v = splitSize, v.range(of: #"^[0-9]+(\.[0-9]+)?[kKmMgG]?$"#, options: .regularExpression) == nil {
            Dialogs.error("Piece size not understood", "Type a size like 100M or 2G (M = megabytes, G = gigabytes), or choose No.")
            return
        }
        if splitSize != nil && FileManager.default.fileExists(atPath: target.path + ".001") {
            Dialogs.error("Pieces with this name exist", "\u{201C}\(target.lastPathComponent).001\u{201D} is already there. Choose another name.")
            return
        }
        var s = AddSettings(archive: target)
        s.volume = FileManager.default.fileExists(atPath: target.path) ? nil : splitSize
        s.format = ext
        s.level = AddWindow.levels[level.indexOfSelectedItem].0
        s.password = password1.isEmpty ? nil : password1
        s.encryptNames = encryptNames.state == .on
        s.zipCrypto = zipCrypto && s.password != nil
        s.keepMacFiles = keepMac.state == .on
        result = s
        NSApp.stopModal()
        window.close()
    }

    @objc private func cancelPressed() {
        NSApp.stopModal()
        window.close()
    }

    /// Show it and wait for the answer.
    func run() -> AddSettings? {
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
        NSApp.runModal(for: window)
        return result
    }
}
