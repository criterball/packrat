// SPDX-License-Identifier: GPL-3.0-or-later
// Spike: a Finder Sync extension built without Xcode. Adds "PackRat ▸ …" to Finder's context menu
// and hands the selection to the PackRat app through a packrat:// link (extensions are sandboxed).
import Cocoa
import FinderSync

@objc(FinderSync)
class FinderSync: FIFinderSync {
    override init() {
        super.init()
        FIFinderSyncController.default().directoryURLs = [URL(fileURLWithPath: "/")]
        NSLog("PackRat spike: Finder extension loaded")
    }

    override func menu(for menuKind: FIMenuKind) -> NSMenu? {
        guard menuKind == .contextualMenuForItems || menuKind == .contextualMenuForContainer else { return nil }
        let sub = NSMenu(title: "PackRat")
        sub.addItem(withTitle: "Extract Here", action: #selector(extractHere(_:)), keyEquivalent: "")
        sub.addItem(withTitle: "Add to archive…", action: #selector(addToArchive(_:)), keyEquivalent: "")
        let top = NSMenuItem(title: "PackRat", action: nil, keyEquivalent: "")
        top.submenu = sub
        let menu = NSMenu(title: "")
        menu.addItem(top)
        return menu
    }

    @objc func extractHere(_ sender: AnyObject?) { send("extract-here") }
    @objc func addToArchive(_ sender: AnyObject?) { send("add") }

    private func send(_ action: String) {
        let items = FIFinderSyncController.default().selectedItemURLs() ?? []
        var c = URLComponents()
        c.scheme = "packrat"
        c.host = action
        c.queryItems = items.map { URLQueryItem(name: "f", value: $0.path) }
        if let url = c.url { NSWorkspace.shared.open(url) }
    }
}
