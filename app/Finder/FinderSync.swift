// SPDX-License-Identifier: GPL-3.0-or-later
// PackRat's Finder menu (a Finder Sync extension): "PackRat ▸ Extract Here / Extract to "name/" /
// Test / Add to archive… / Add to "name.zip" / Add to "name.7z"", like 7-Zip's context menu.
// Extensions are sandboxed and cannot touch the files: each item hands the selection to the
// PackRat app through a packrat:// link.
import Cocoa
import FinderSync

private let archiveExts: Set<String> = ["zip", "7z", "tar", "gz", "tgz", "bz2", "tbz", "tbz2", "xz", "txz", "zst", "tzst", "rar"]
private let doubleExts = [".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst"]

@objc(FinderSync)
class FinderSync: FIFinderSync {
    override init() {
        super.init()
        FIFinderSyncController.default().directoryURLs = [URL(fileURLWithPath: "/")]
    }

    /// "name.7z.001" (a piece of a split archive)
    private func isPiece(_ u: URL) -> Bool {
        let e = u.pathExtension
        return e.count >= 3 && e.allSatisfy { $0.isASCII && $0.isNumber } && archiveExts.contains(u.deletingPathExtension().pathExtension.lowercased())
    }

    private func stem(_ u: URL) -> String {
        if isPiece(u) { return stem(u.deletingPathExtension()) }
        let n = u.lastPathComponent
        if let d = doubleExts.first(where: { n.lowercased().hasSuffix($0) }) { return String(n.dropLast(d.count)) }
        return u.deletingPathExtension().lastPathComponent
    }

    private func base(_ items: [URL]) -> String {
        guard let first = items.first else { return "Archive" }
        if items.count > 1 { return first.deletingLastPathComponent().lastPathComponent }
        return first.hasDirectoryPath ? first.lastPathComponent : first.deletingPathExtension().lastPathComponent
    }

    override func menu(for menuKind: FIMenuKind) -> NSMenu? {
        guard menuKind == .contextualMenuForItems else { return nil }
        let items = FIFinderSyncController.default().selectedItemURLs() ?? []
        guard !items.isEmpty else { return nil }
        let archives = items.filter { (archiveExts.contains($0.pathExtension.lowercased()) || isPiece($0)) && !$0.hasDirectoryPath }
        let sub = NSMenu(title: "PackRat")
        func add(_ title: String, _ sel: Selector) { sub.addItem(withTitle: title, action: sel, keyEquivalent: "") }
        if !archives.isEmpty {
            if archives.count == 1 { add("Open Archive", #selector(openArchive(_:))) }
            add("Extract Files\u{2026}", #selector(extractAsk(_:)))
            add("Extract Here", #selector(extractHere(_:)))
            add(archives.count == 1 ? "Extract to \u{201C}\(stem(archives[0]))/\u{201D}" : "Extract Each to Its Own Folder", #selector(extractTo(_:)))
            add("Test Archive", #selector(test(_:)))
            sub.addItem(.separator())
        }
        let b = base(items)
        add("Add to Archive\u{2026}", #selector(addDialog(_:)))
        add("Add to \u{201C}\(b).7z\u{201D}", #selector(add7z(_:)))
        add("Add to \u{201C}\(b).zip\u{201D}", #selector(addZip(_:)))
        let top = NSMenuItem(title: "PackRat", action: nil, keyEquivalent: "")
        top.submenu = sub
        let menu = NSMenu(title: "")
        menu.addItem(top)
        return menu
    }

    @objc func openArchive(_ s: AnyObject?) { send("open-archive") }
    @objc func extractAsk(_ s: AnyObject?) { send("extract-ask") }
    @objc func extractHere(_ s: AnyObject?) { send("extract-here") }
    @objc func extractTo(_ s: AnyObject?) { send("extract-to") }
    @objc func test(_ s: AnyObject?) { send("test") }
    @objc func addDialog(_ s: AnyObject?) { send("add") }
    @objc func add7z(_ s: AnyObject?) { send("add-7z") }
    @objc func addZip(_ s: AnyObject?) { send("add-zip") }

    private func send(_ action: String) {
        let items = FIFinderSyncController.default().selectedItemURLs() ?? []
        var c = URLComponents()
        c.scheme = "packrat"
        c.host = action
        c.queryItems = items.map { URLQueryItem(name: "f", value: $0.path) }
        if let url = c.url { NSWorkspace.shared.open(url) }
    }
}
