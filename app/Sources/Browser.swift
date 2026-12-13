// SPDX-License-Identifier: GPL-3.0-or-later
// The archive browser (like 7-Zip's file manager): look inside an archive, go into folders, open a
// file, extract the selected items.
import Cocoa
import UniformTypeIdentifiers

final class BrowserWindow: ThemedWindow, NSTableViewDataSource, NSTableViewDelegate {
    struct Node {
        let name: String
        let path: String // full name in the archive, no trailing "/"
        let isDir: Bool
        var size: Int64
        var packed: Int64
        var mtime: Date?
    }

    let archive: URL
    private weak var app: AppDelegate?
    private var password: String?
    private var all: [Node] = []
    private var cwd = "" // "" = top level
    private var rows: [Node] = []
    private let table = NSTableView()
    private let path = label("", size: 13, bold: true)
    private let status = label("Reading…", size: 12.5, color: .secondaryLabelColor)
    private let up = NSButton(title: "\u{2191} Up", target: nil, action: nil)
    private let extract = NSButton(title: "Extract\u{2026}", target: nil, action: nil)
    private let testB = NSButton(title: "Test", target: nil, action: nil)
    private let df: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f
    }()

    init(archive: URL, app: AppDelegate) {
        self.archive = archive
        self.app = app
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 760, height: 480), styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        super.init(window: w)
        w.title = archive.lastPathComponent
        w.representedURL = archive
        w.isReleasedWhenClosed = false
        w.minSize = NSSize(width: 520, height: 300)
        for (id, title, width) in [("name", "Name", 340.0), ("size", "Size", 100.0), ("packed", "Packed", 100.0), ("date", "Modified", 170.0)] {
            let c = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(id))
            c.title = title
            c.width = width
            table.addTableColumn(c)
        }
        table.dataSource = self
        table.delegate = self
        table.allowsMultipleSelection = true
        table.usesAlternatingRowBackgroundColors = true
        table.target = self
        table.doubleAction = #selector(doubleClicked)
        table.rowHeight = 22
        let scroll = NSScrollView()
        scroll.documentView = table
        scroll.hasVerticalScroller = true
        up.target = self; up.action = #selector(goUp)
        extract.target = self; extract.action = #selector(extractSelected)
        testB.target = self; testB.action = #selector(testArchive)
        path.lineBreakMode = .byTruncatingMiddle
        let bar = NSStackView(views: [up, path, NSView(), testB, extract])
        let stack = NSStackView(views: [bar, scroll, status])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 8
        stack.edgeInsets = NSEdgeInsets(top: 10, left: 12, bottom: 8, right: 12)
        for v in [bar, scroll] {
            v.translatesAutoresizingMaskIntoConstraints = false
            v.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -24).isActive = true
        }
        scroll.setContentHuggingPriority(.defaultLow, for: .vertical)
        w.contentView = stack
        Themer.apply(w, resize: false)
        w.center()
        load()
    }

    func show() {
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    // MARK: reading the archive

    private var run: EngineRun?

    private func load() {
        var found: [Node] = []
        var errorKind = ""
        var message = ""
        let r = EngineRun(["list", archive.path], password: password)
        r.onEvent = { e in
            switch e["event"] as? String {
            case "entry":
                let name = (e["name"] as? String ?? "").trimmingCharacters(in: CharacterSet(charactersIn: "/"))
                let t = (e["mtime"] as? NSNumber).map { Date(timeIntervalSince1970: $0.doubleValue) }
                found.append(Node(name: (name as NSString).lastPathComponent, path: name, isDir: e["dir"] as? Bool ?? false,
                                  size: (e["size"] as? NSNumber)?.int64Value ?? 0, packed: (e["packed"] as? NSNumber)?.int64Value ?? 0,
                                  mtime: t?.timeIntervalSince1970 == 0 ? nil : t))
            case "error":
                errorKind = e["kind"] as? String ?? ""
                message = e["message"] as? String ?? ""
            default: break
            }
        }
        r.onExit = { [weak self] status, _ in
            guard let self = self else { return }
            self.run = nil
            if status == 0 {
                // Mac extras (._ files, __MACOSX) are bookkeeping: hidden here, as in Finder
                self.all = found.filter { !$0.path.hasPrefix("__MACOSX") && !$0.name.hasPrefix("._") }
                self.show(folder: "")
            } else if errorKind == "password_needed" || errorKind == "wrong_password" {
                if let pw = Dialogs.password(archive: self.archive.lastPathComponent, wrong: errorKind == "wrong_password") {
                    self.password = pw
                    self.load()
                } else {
                    self.window.close()
                }
            } else {
                Dialogs.error("Could not open \u{201C}\(self.archive.lastPathComponent)\u{201D}", message)
                self.window.close()
            }
        }
        run = r
        try? r.start()
    }

    /// The items directly inside `folder` (folders that only appear in paths are made up).
    private func show(folder: String) {
        cwd = folder
        let prefix = folder.isEmpty ? "" : folder + "/"
        var dirs: [String: Node] = [:]
        var files: [Node] = []
        for n in all where n.path.hasPrefix(prefix) && n.path != folder {
            let rest = String(n.path.dropFirst(prefix.count))
            if let slash = rest.firstIndex(of: "/") {
                let d = String(rest[..<slash])
                var node = dirs[d] ?? Node(name: d, path: prefix + d, isDir: true, size: 0, packed: 0, mtime: nil)
                node.size += n.isDir ? 0 : n.size
                node.packed += n.packed
                dirs[d] = node
            } else if n.isDir {
                var node = dirs[rest] ?? Node(name: rest, path: n.path, isDir: true, size: 0, packed: 0, mtime: n.mtime)
                node.mtime = n.mtime
                dirs[rest] = node
            } else {
                files.append(n)
            }
        }
        let cmp: (Node, Node) -> Bool = { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        rows = dirs.values.sorted(by: cmp) + files.sorted(by: cmp)
        table.reloadData()
        table.deselectAll(nil)
        up.isEnabled = !folder.isEmpty
        path.stringValue = folder.isEmpty ? archive.lastPathComponent : archive.lastPathComponent + " \u{203A} " + folder.replacingOccurrences(of: "/", with: " \u{203A} ")
        let total = all.filter { !$0.isDir }.reduce(Int64(0)) { $0 + $1.size }
        status.stringValue = "\(rows.count) item(s) here · \(all.filter { !$0.isDir }.count) file(s), \(formatBytes(total)) in the archive"
        Themer.apply(window, resize: false)
    }

    // MARK: table

    func numberOfRows(in tableView: NSTableView) -> Int { rows.count }

    func tableView(_ tableView: NSTableView, viewFor col: NSTableColumn?, row: Int) -> NSView? {
        let n = rows[row]
        let t = Theme.current
        let font = Themer.font(nil, base: 13, theme: t)
        let text: String
        switch col?.identifier.rawValue {
        case "name": text = n.name
        case "size": text = n.isDir && n.size == 0 ? "" : formatBytes(n.size)
        case "packed": text = n.packed > 0 ? formatBytes(n.packed) : ""
        default: text = n.mtime.map { df.string(from: $0) } ?? ""
        }
        let f = NSTextField(labelWithString: text)
        f.font = font
        f.textColor = t.text ?? .labelColor
        f.lineBreakMode = .byTruncatingMiddle
        if col?.identifier.rawValue == "name" {
            let icon = NSImageView(image: n.isDir ? NSWorkspace.shared.icon(for: .folder)
                : NSWorkspace.shared.icon(for: UTType(filenameExtension: (n.name as NSString).pathExtension) ?? .data))
            icon.imageScaling = .scaleProportionallyUpOrDown
            icon.widthAnchor.constraint(equalToConstant: 18).isActive = true
            icon.heightAnchor.constraint(equalToConstant: 18).isActive = true
            let s = NSStackView(views: [icon, f])
            s.spacing = 6
            return s
        }
        if col?.identifier.rawValue != "date" { f.alignment = .right }
        return f
    }

    @objc private func doubleClicked() {
        let r = table.clickedRow
        guard r >= 0 && r < rows.count else { return }
        let n = rows[r]
        if n.isDir {
            show(folder: n.path)
        } else {
            // like 7-Zip: extract it to a private temporary folder and open it there
            let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("PackRat-open-\(UUID().uuidString.prefix(8))")
            app?.enqueue(.extract(archive, dest: .folder(tmp), Selection(only: [n.path], base: cwd.isEmpty ? nil : cwd, password: password, openAfter: n.name)))
        }
    }

    @objc private func goUp() {
        guard !cwd.isEmpty else { return }
        show(folder: (cwd as NSString).deletingLastPathComponent)
    }

    @objc private func extractSelected() {
        let picked = table.selectedRowIndexes.map { rows[$0].path }
        let p = NSOpenPanel()
        p.canChooseFiles = false
        p.canChooseDirectories = true
        p.canCreateDirectories = true
        p.prompt = "Extract Here"
        p.message = picked.isEmpty ? (cwd.isEmpty ? "Extract everything to:" : "Extract this folder\u{2019}s contents to:") : "Extract \(picked.count) selected item(s) to:"
        p.directoryURL = archive.deletingLastPathComponent()
        guard p.runModal() == .OK, let d = p.url else { return }
        let only = picked.isEmpty ? (cwd.isEmpty ? [] : [cwd]) : picked
        app?.enqueue(.extract(archive, dest: .folder(d), Selection(only: only, base: cwd.isEmpty ? nil : cwd, password: password, openAfter: nil)))
    }

    @objc private func testArchive() {
        app?.enqueue(.test(archive))
    }
}
