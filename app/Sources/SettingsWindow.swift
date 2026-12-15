// SPDX-License-Identifier: GPL-3.0-or-later
// Settings, Help and the menu bar.
import Cocoa

/// A window that follows theme / text-size changes while it is open.
class ThemedWindow: NSObject {
    let window: NSWindow
    private var observer: NSObjectProtocol?

    init(window: NSWindow) {
        self.window = window
        super.init()
        observer = NotificationCenter.default.addObserver(forName: .packRatSettingsChanged, object: nil, queue: .main) { [weak self] _ in
            guard let self = self else { return }
            Themer.apply(self.window)
        }
    }

    deinit {
        if let o = observer { NotificationCenter.default.removeObserver(o) }
    }
}

final class SettingsWindow: ThemedWindow {
    private let theme = NSPopUpButton()
    private let size = NSPopUpButton()
    private let format = NSPopUpButton()
    private let level = NSPopUpButton()
    private let skipMac = NSButton(checkboxWithTitle: "When compressing: leave out Mac files\n(.DS_Store, ._ files)", target: nil, action: nil)
    private let extras = NSButton(checkboxWithTitle: "When extracting: put back Mac extras\n(tags, comments, resource forks)", target: nil, action: nil)
    private let sums = NSButton(checkboxWithTitle: "Checksums in the Finder menu\n(CRC-32, CRC-64, SHA-1, SHA-256, SHA-512)", target: nil, action: nil)
    private let smart = NSButton(checkboxWithTitle: "Extract to \u{201C}name/\u{201D}: no double folders\n(an archive with one folder or file inside)", target: nil, action: nil)

    init() {
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 560, height: 340), styleMask: [.titled, .closable], backing: .buffered, defer: false)
        super.init(window: w)
        w.title = "\(appTitle) Settings"
        w.isReleasedWhenClosed = false
        for t in ThemeName.allCases { theme.addItem(withTitle: t.title) }
        for s in TextSize.allCases { size.addItem(withTitle: s.title) }
        for (_, t) in AddWindow.formats { format.addItem(withTitle: t) }
        for (_, t) in AddWindow.levels { level.addItem(withTitle: t) }
        for c in [theme, size, format, level] {
            c.target = self
            c.action = #selector(changed)
        }
        for c in [skipMac, extras, smart, sums] {
            c.target = self
            c.action = #selector(changed)
        }
        let grid = NSGridView(views: [
            [label("Theme:"), theme],
            [label("Text size:"), size],
            [label("New archives:"), format],
            [label("Compression:"), level],
            [NSGridCell.emptyContentView, skipMac],
            [NSGridCell.emptyContentView, extras],
            [NSGridCell.emptyContentView, smart],
            [NSGridCell.emptyContentView, sums],
            [NSGridCell.emptyContentView, label("Changes apply straight away.", size: 12.5, color: .secondaryLabelColor, wrap: 380)],
        ])
        grid.column(at: 0).xPlacement = .trailing
        grid.rowSpacing = 10
        grid.columnSpacing = 10
        let stack = NSStackView(views: [grid])
        stack.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)
        w.contentView = stack
        load()
        Themer.apply(w)
        w.center()
    }

    private func load() {
        theme.selectItem(at: ThemeName.allCases.firstIndex(of: Settings.theme) ?? 0)
        size.selectItem(at: Settings.textSize.rawValue)
        format.selectItem(at: AddWindow.formats.firstIndex { $0.0 == Settings.defaultFormat } ?? 0)
        level.selectItem(at: AddWindow.levels.firstIndex { $0.0 == Settings.defaultLevel } ?? 3)
        skipMac.state = Settings.skipMacFiles ? .on : .off
        extras.state = Settings.restoreMacExtras ? .on : .off
        smart.state = Settings.smartExtract ? .on : .off
        sums.state = Settings.checksumMenu ? .on : .off
    }

    @objc private func changed() {
        Settings.theme = ThemeName.allCases[max(0, theme.indexOfSelectedItem)]
        Settings.textSize = TextSize(rawValue: size.indexOfSelectedItem) ?? .normal
        Settings.defaultFormat = AddWindow.formats[max(0, format.indexOfSelectedItem)].0
        Settings.defaultLevel = AddWindow.levels[max(0, level.indexOfSelectedItem)].0
        Settings.skipMacFiles = skipMac.state == .on
        Settings.restoreMacExtras = extras.state == .on
        Settings.smartExtract = smart.state == .on
        if Settings.checksumMenu != (sums.state == .on) { Settings.checksumMenu = sums.state == .on }
    }

    func show() {
        load()
        Themer.apply(window)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
}

let helpText = """
PackRat — a free archiver for macOS that works like 7-Zip on Windows.
EXPERIMENTAL: keep backups of anything important.

THE FINDER MENU
Right-click files or folders in Finder and choose PackRat:
• Open Archive — look inside: go into folders, open a file, extract only what you select (anywhere you like), or test the archive.
• Extract Here — into the folder the archive is in.
• Extract to "name/" — into a new folder named after the archive. If the archive holds just one folder or one file, you get that folder or file directly, without a second folder around it (no "Photos/Photos/"). Can be switched off in Settings.
• Add to Archive… — choose name, format, compression, password and split size. If the archive already exists, the files are added to it (items with the same name are replaced).
  Passwords: 7z uses AES-256 and can hide the file names too. ZIP offers AES-256 (strong; needs 7-Zip, Keka, PackRat or similar to open) or ZipCrypto (weak, but opens in the zip tools built into Windows and macOS); ZIP always shows the file names.
• Add to "name.zip" — straight away, in your default format (ZIP until you choose another in Settings: then the menu shows that one, for example "name.7z").
If the menu is missing: open PackRat and click "Turn on" (or "Use this copy") next to "Finder right-click menu", or switch on "PackRat Finder Menu" in System Settings › General › Login Items & Extensions › Finder. If it still does not appear, relaunch Finder (hold Option, right-click Finder in the Dock › Relaunch).

SERVICES
While the PackRat Finder menu is on, PackRat's Services are hidden (they would repeat the same items). With the Finder menu off, right-click › Services › PackRat offers Extract to Folder, Extract Here, Add to Archive… and Add to .zip instead.

FORMATS
Opens and creates: ZIP (opens everywhere), 7z (smallest), tar and its compressed kinds (tar.gz, tar.bz2, tar.xz, tar.zst, tar.lz4, tar.lz, tar.br, tar.lzma), single compressed files (.gz, .bz2, .xz, .zst, .lz4, .lz, .br, .lzma), comic book archives (.cbz, .cb7, .cbt).
Opens only: RAR and .cbr; .Z and tar.Z; Java/Android/iOS packages, add-ons and e-books (.jar, .apk, .ipa, .xpi, .epub); Linux packages and archives (.deb, .rpm, .cpio, .a); Windows cabinets (.cab) and self-extracting programs (.exe with a 7z, ZIP or RAR inside); LHA/LZH; Mac disk images and CD/DVD images (.dmg, .iso, .cdr — read with macOS's own disk image tool, never shown in Finder), installer packages (.pkg — see what an installer contains before running it) and xar.
Inside ZIP and 7z, also the less common methods: Deflate64 (Windows), PPMd, XZ, Zstd, Brotli, LZ4 and the old PKZIP methods.
RAR archives are extracted only — never created (the RAR licence allows extracting only).

PASSWORDS
ZIP and 7z can be protected with AES-256. For 7z, "Encrypt file names" also hides the names.
A forgotten password cannot be recovered — by anyone.

CHECKSUMS (off unless you switch them on)
Settings › "Checksums in the Finder menu" adds PackRat › Checksum ▸ CRC-32, CRC-64, SHA-1, SHA-256, SHA-512 or All of them to the right-click menu, and File › Calculate Checksums… here. Folders: every file in them gets its own line. The results window can copy or save them (one kind: the same format as the shasum tool, so "shasum -c" can check them later), and you can paste a checksum, for example from a download page, to see at once whether a file matches. SHA-256 is the usual choice for checking downloads; CRC values are quick but only catch accidental damage.

SPLIT ARCHIVES
Add to Archive… › "Split into pieces" cuts a new archive into pieces of the size you choose (for example 4092M for FAT32 USB sticks, or to email a big archive): Photos.7z.001, Photos.7z.002, … Keep all pieces in one folder. To open or extract, use any piece. Other archivers (7-Zip, Keka) read these pieces too.

ADDING TO AN ARCHIVE
Open the archive (Open Archive) and click "Add…" or drag files onto its window: they go into the folder you are looking at. Items with the same name are replaced; everything else stays. Works for ZIP, 7z and tar kinds (not RAR, not single .gz/.xz files, not split archives). ZIP keeps the other items as they are; 7z and tar are rebuilt, using a temporary folder next to the archive. The old archive is only replaced when everything worked.

SAFETY
PackRat never writes outside the folder you extract to, even if an archive tries (names with "../" or absolute paths are skipped and reported). Half-written files never appear: cancelled or failed work leaves nothing behind. The one-click "Add to" items never change an existing archive: a new name is chosen.

MAC FILES
When compressing, Mac bookkeeping files (.DS_Store, ._ files) are left out, so archives stay clean on Windows. When extracting archives made on a Mac, their tags, comments and resource forks are put back onto the files. Both can be changed in Settings.

SETTINGS (PackRat › Settings…, ⌘,)
Theme: System, Light, Dark, Dark Blue, Matrix. Text size: Small to Extra Large. Default format for new archives.

LICENCE
PackRat is free software under the GNU GPL version 3 or later. RAR extraction uses the unRAR source code by Alexander Roshal in a separate helper program, under the unRAR licence (UNRAR-LICENSE.txt inside the app).
"""

final class HelpWindow: ThemedWindow {
    init() {
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 620, height: 560), styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
        super.init(window: w)
        w.title = "\(appTitle) Help"
        w.isReleasedWhenClosed = false
        let scroll = NSTextView.scrollableTextView()
        let tv = scroll.documentView as! NSTextView
        tv.isEditable = false
        tv.textContainerInset = NSSize(width: 14, height: 14)
        tv.string = helpText
        w.contentView = scroll
        Themer.apply(w, resize: false)
        w.center()
    }

    func show() {
        Themer.apply(window, resize: false)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
}

/// Shown only while Settings › "Checksums in the Finder menu" is on.
private func checksumMenuItem(_ i: NSMenuItem) -> NSMenuItem {
    i.isHidden = !Settings.checksumMenu
    NotificationCenter.default.addObserver(forName: .packRatSettingsChanged, object: nil, queue: .main) { _ in
        i.isHidden = !Settings.checksumMenu
    }
    return i
}

enum MenuBar {
    static func build(target: AppDelegate) {
        let main = NSMenu()
        func sub(_ title: String, _ items: [NSMenuItem]) {
            let m = NSMenu(title: title)
            items.forEach(m.addItem)
            let i = NSMenuItem(title: title, action: nil, keyEquivalent: "")
            i.submenu = m
            main.addItem(i)
        }
        func item(_ t: String, _ a: Selector?, _ k: String, _ tgt: AnyObject? = nil) -> NSMenuItem {
            let i = NSMenuItem(title: t, action: a, keyEquivalent: k)
            i.target = tgt
            return i
        }
        sub("PackRat", [
            item("About PackRat", #selector(AppDelegate.showAbout), "", target),
            .separator(),
            item("Settings…", #selector(AppDelegate.showSettings), ",", target),
            .separator(),
            item("Hide PackRat", #selector(NSApplication.hide(_:)), "h"),
            .separator(),
            item("Quit PackRat", #selector(NSApplication.terminate(_:)), "q"),
        ])
        sub("File", [
            item("Compress…", #selector(AppDelegate.compressAsk), "n", target),
            item("Extract…", #selector(AppDelegate.extractAsk), "o", target),
            checksumMenuItem(item("Calculate Checksums\u{2026}", #selector(AppDelegate.checksumAsk), "", target)),
            .separator(),
            item("Close", #selector(NSWindow.performClose(_:)), "w"),
        ])
        sub("Edit", [
            item("Undo", Selector(("undo:")), "z"),
            item("Redo", Selector(("redo:")), "Z"),
            .separator(),
            item("Cut", #selector(NSText.cut(_:)), "x"),
            item("Copy", #selector(NSText.copy(_:)), "c"),
            item("Paste", #selector(NSText.paste(_:)), "v"),
            item("Select All", #selector(NSText.selectAll(_:)), "a"),
        ])
        sub("Window", [
            item("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m"),
            item("PackRat", #selector(AppDelegate.showMainWindow), "0", target),
        ])
        sub("Help", [item("PackRat Help", #selector(AppDelegate.showHelp), "?", target)])
        NSApp.mainMenu = main
    }
}
