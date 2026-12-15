// SPDX-License-Identifier: GPL-3.0-or-later
// PackRat — a free archiver for macOS that works like 7-Zip on Windows.
// EXPERIMENTAL — use at your own risk; keep backups.
import Cocoa

let finderExtensionID = "org.packrat.PackRat.FinderSync"

/// The version from Info.plist (set from Cargo.toml by make_app.sh), and "PackRat 0.0.8" for title bars.
let appVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
let appTitle = appVersion.isEmpty ? "PackRat" : "PackRat \(appVersion)"

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var queue: [Job] = []
    private var current: JobRunner?
    private var gotWork = false
    private var mainWindow: MainWindow?

    private var settingsWindow: SettingsWindow?
    private var helpWindow: HelpWindow?

    @objc func showSettings() {
        if settingsWindow == nil { settingsWindow = SettingsWindow() }
        settingsWindow?.show()
    }

    @objc func showHelp() {
        if helpWindow == nil { helpWindow = HelpWindow() }
        helpWindow?.show()
    }

    @objc func showMainWindow() { showMain() }

    @objc func showAbout() {
        let credits = NSAttributedString(string: "A free archiver for macOS that works like 7-Zip on Windows.\nEXPERIMENTAL — keep backups.\n\nGNU GPL v3 or later. RAR extraction: unRAR source code by Alexander Roshal (unRAR licence), in a separate helper.",
                                         attributes: [.font: NSFont.systemFont(ofSize: 11), .foregroundColor: NSColor.labelColor])
        NSApp.orderFrontStandardAboutPanel(options: [.credits: credits])
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc func compressAsk() {
        let p = NSOpenPanel()
        p.allowsMultipleSelection = true
        p.canChooseDirectories = true
        p.prompt = "Compress"
        if p.runModal() == .OK { addDialog(p.urls) }
    }

    private var checksumWindows: [ChecksumWindow] = []

    func showChecksums(_ results: [ChecksumWindow.Result]) {
        checksumWindows.removeAll { !$0.window.isVisible }
        let w = ChecksumWindow(results: results)
        checksumWindows.append(w)
        w.show()
    }

    /// File › Calculate Checksums… (shown when switched on in Settings).
    @objc func checksumAsk() {
        let p = NSOpenPanel()
        p.allowsMultipleSelection = true
        p.canChooseDirectories = true
        p.prompt = "Calculate"
        p.message = "Choose files (or folders) — PackRat calculates CRC-32, CRC-64, SHA-1, SHA-256 and SHA-512."
        if p.runModal() == .OK { enqueue(.checksum(p.urls, algo: "all")) }
    }

    @objc func extractAsk() {
        let p = NSOpenPanel()
        p.allowsMultipleSelection = true
        p.prompt = "Extract"
        if p.runModal() == .OK { perform(.extractToFolder, p.urls) }
    }

    // MARK: Services (right-click › Services / Quick Actions, like Keka's entries)

    private func serviceFiles(_ pb: NSPasteboard) -> [URL] {
        if let urls = pb.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL], !urls.isEmpty {
            return urls
        }
        // the classic file-name list Finder sends to Services
        let names = pb.propertyList(forType: NSPasteboard.PasteboardType("NSFilenamesPboardType")) as? [String] ?? []
        return names.map { URL(fileURLWithPath: $0) }
    }

    @objc func extractToFolderService(_ pb: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        gotWork = true
        perform(.extractToFolder, serviceFiles(pb))
    }

    @objc func extractHereService(_ pb: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        gotWork = true
        perform(.extractHere, serviceFiles(pb))
    }

    @objc func addZipService(_ pb: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        gotWork = true
        let files = serviceFiles(pb)
        if !files.isEmpty { perform(.addZip, files) }
    }

    /// First start of a new version: switch the Finder menu on (unless the user turned it off) and
    /// let macOS re-read PackRat's Services.
    private func firstStartOfThisVersion() {
        let ver = appVersion
        let d = UserDefaults.standard
        guard d.string(forKey: "lastVersion") != ver else { return }
        d.set(ver, forKey: "lastVersion")
        if d.object(forKey: "finderMenuWanted") as? Bool ?? true {
            MainWindow.switchFinderMenu(on: true)
        }
        let pbs = Process()
        pbs.executableURL = URL(fileURLWithPath: "/System/Library/CoreServices/pbs")
        pbs.arguments = ["-update"]
        try? pbs.run()
    }

    @objc func compressService(_ pb: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        gotWork = true
        let files = serviceFiles(pb)
        if !files.isEmpty { addDialog(files) }
    }

    func applicationWillFinishLaunching(_ n: Notification) {
        NSApp.servicesProvider = self
        MenuBar.build(target: self)
        // files opened from the archive browser are extracted to PackRat-open-… folders: tidy old ones
        let tmp = FileManager.default.temporaryDirectory
        if let items = try? FileManager.default.contentsOfDirectory(at: tmp, includingPropertiesForKeys: [.contentModificationDateKey]) {
            for u in items where u.lastPathComponent.hasPrefix("PackRat-open-") {
                let t = (try? u.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? Date()
                if Date().timeIntervalSince(t) > 24 * 3600 { try? FileManager.default.removeItem(at: u) }
            }
        }
        NSAppleEventManager.shared().setEventHandler(self, andSelector: #selector(handleURL(_:reply:)),
                                                     forEventClass: AEEventClass(kInternetEventClass), andEventID: AEEventID(kAEGetURL))
    }

    func applicationDidFinishLaunching(_ n: Notification) {
        firstStartOfThisVersion()
        broadcastChecksumMenu() // the Finder menu learns the current setting
        // Started on its own (not by the Finder menu or an opened file): show the main window.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
            if !self.gotWork { self.showMain() }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if !hasVisibleWindows { showMain() }
        return true
    }

    func showMain() {
        if mainWindow == nil { mainWindow = MainWindow(app: self) }
        mainWindow?.show()
    }

    /// Files opened with PackRat (double-click, Open With, dropped on the Dock icon).
    func application(_ sender: NSApplication, open urls: [URL]) {
        gotWork = true
        // Open With / Dock icon: archives open in the browser (like 7-Zip); other files are compressed
        archivesIn(urls).forEach(browse)
        let others = urls.filter { !isArchive($0) }
        if !others.isEmpty { addDialog(others) }
    }

    /// Dropped on the main window: archives are extracted (next to themselves), anything else is
    /// offered for compressing.
    func handle(files urls: [URL]) {
        let archives = archivesIn(urls)
        let others = urls.filter { !isArchive($0) }
        for a in archives { enqueue(.extract(a, dest: .toFolder)) }
        if !others.isEmpty { addDialog(others) }
    }

    private var browsers: [BrowserWindow] = []

    /// Open an archive in the browser (like 7-Zip's file manager).
    func browse(_ a: URL) {
        browsers.removeAll { !$0.window.isVisible }
        let b = BrowserWindow(archive: a, app: self)
        browsers.append(b)
        b.show()
    }

    @objc func handleURL(_ e: NSAppleEventDescriptor, reply: NSAppleEventDescriptor) {
        gotWork = true
        guard let s = e.paramDescriptor(forKeyword: keyDirectObject)?.stringValue,
              let c = URLComponents(string: s), let action = Action(rawValue: c.host ?? "") else { return }
        let files = (c.queryItems ?? []).filter { $0.name == "f" }.compactMap { $0.value }.map { URL(fileURLWithPath: $0) }
        guard !files.isEmpty else { return }
        let algo = (c.queryItems ?? []).first { $0.name == "a" }?.value ?? "sha256"
        perform(action, files, algo: algo)
    }

    func perform(_ action: Action, _ files: [URL], algo: String = "sha256") {
        switch action {
        case .extractHere: archivesIn(files).forEach { enqueue(.extract($0, dest: .here)) }
        case .extractToFolder, .open: archivesIn(files).forEach { enqueue(.extract($0, dest: .toFolder)) }
        case .extractChoose:
            let p = NSOpenPanel()
            p.canChooseFiles = false
            p.canChooseDirectories = true
            p.canCreateDirectories = true
            p.prompt = "Extract Here"
            p.message = "Choose where to extract \(files.count == 1 ? "\u{201C}\(files[0].lastPathComponent)\u{201D}" : "\(files.count) archives")"
            p.directoryURL = files.first?.deletingLastPathComponent()
            NSApp.activate(ignoringOtherApps: true)
            if p.runModal() == .OK, let d = p.url {
                archivesIn(files).forEach { enqueue(.extract($0, dest: .folder(d))) }
            }
        case .test: archivesIn(files).forEach { enqueue(.test($0)) }
        case .openArchive: archivesIn(files).forEach(browse)
        case .addDialog: addDialog(files)
        case .checksum:
            // only what PackRat offers (the link could come from anywhere)
            let ok = algo == "all" || algo.split(separator: ",").allSatisfy { a in checksumAlgos.contains { $0.0 == a } }
            enqueue(.checksum(files, algo: ok ? algo : "sha256"))
        case .addZip, .add7z, .addDefault:
            // the Finder menu names the format it showed; anything unknown falls back to the default
            let shown = AddWindow.formats.contains { $0.0 == algo } ? algo : Settings.defaultFormat
            let ext = action == .addZip ? "zip" : action == .add7z ? "7z" : shown
            let dir = files[0].deletingLastPathComponent()
            var s = AddSettings(archive: freeURL(dir.appendingPathComponent(suggestedBase(files) + "." + ext)))
            s.format = ext
            s.level = Settings.defaultLevel
            s.keepMacFiles = !Settings.skipMacFiles
            enqueue(.add(files, s))
        }
    }

    func addDialog(_ files: [URL]) {
        let w = AddWindow(inputs: files, suggested: suggestedBase(files))
        if let s = w.run() { enqueue(.add(files, s)) }
    }

    func enqueue(_ j: Job) {
        queue.append(j)
        runNext()
    }

    private func runNext() {
        guard current == nil, !queue.isEmpty else {
            if current == nil && queue.isEmpty { quitIfIdle() }
            return
        }
        let r = JobRunner(queue.removeFirst())
        current = r
        r.finished = { [weak self] in
            self?.current = nil
            self?.runNext()
        }
        r.start()
    }

    /// Started for a job from Finder: quit when everything is done (like 7-Zip's windows).
    private func quitIfIdle() {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
            let browsing = self.browsers.contains { $0.window.isVisible } || self.checksumWindows.contains { $0.window.isVisible }
            if self.current == nil && self.queue.isEmpty && !browsing && !(self.mainWindow?.window.isVisible ?? false) && NSApp.modalWindow == nil {
                NSApp.terminate(nil)
            }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        current == nil && queue.isEmpty
    }
}

// MARK: main window

final class DropView: NSView {
    var onDrop: (([URL]) -> Void)?
    private var hot = false { didSet { needsDisplay = true } }

    override init(frame: NSRect) {
        super.init(frame: frame)
        registerForDraggedTypes([.fileURL])
    }
    required init?(coder: NSCoder) { fatalError() }

    override func draw(_ r: NSRect) {
        let p = NSBezierPath(roundedRect: bounds.insetBy(dx: 2, dy: 2), xRadius: 14, yRadius: 14)
        let t = Theme.current
        let accent = t.accent ?? .controlAccentColor
        (hot ? accent.withAlphaComponent(0.15) : (t.secondary ?? .quaternaryLabelColor).withAlphaComponent(0.08)).setFill()
        p.fill()
        p.lineWidth = 2
        p.setLineDash([8, 6], count: 2, phase: 0)
        (hot ? accent : (t.secondary ?? .tertiaryLabelColor)).setStroke()
        p.stroke()
    }

    override func draggingEntered(_ s: NSDraggingInfo) -> NSDragOperation { hot = true; return .copy }
    override func draggingExited(_ s: NSDraggingInfo?) { hot = false }
    override func performDragOperation(_ s: NSDraggingInfo) -> Bool {
        hot = false
        let urls = s.draggingPasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL] ?? []
        if !urls.isEmpty { onDrop?(urls) }
        return !urls.isEmpty
    }
}

final class MainWindow: ThemedWindow {
    private weak var app: AppDelegate?
    private let finderStatus = label("", size: 13)
    private let finderButton = NSButton(title: "", target: nil, action: nil)

    init(app: AppDelegate) {
        self.app = app
        super.init(window: NSWindow(contentRect: NSRect(x: 0, y: 0, width: 520, height: 400), styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false))
        window.title = appTitle
        window.isReleasedWhenClosed = false
        let drop = DropView(frame: .zero)
        drop.onDrop = { [weak app] urls in app?.handle(files: urls) }
        let hint = label("Drop files here", size: 17, bold: true, color: .secondaryLabelColor)
        let hint2 = label("Archives are extracted next to themselves.\nEverything else is compressed.", size: 14, color: .secondaryLabelColor, wrap: 400)
        hint2.alignment = .center
        let inner = NSStackView(views: [hint, hint2])
        inner.orientation = .vertical
        inner.alignment = .centerX
        inner.spacing = 8
        inner.translatesAutoresizingMaskIntoConstraints = false
        drop.addSubview(inner)
        NSLayoutConstraint.activate([inner.centerXAnchor.constraint(equalTo: drop.centerXAnchor), inner.centerYAnchor.constraint(equalTo: drop.centerYAnchor)])
        let compress = NSButton(title: "Compress…", target: self, action: #selector(compress))
        let extract = NSButton(title: "Extract…", target: self, action: #selector(extract))
        // Settings: a small, plain cog at the right end of the button row
        let gear = NSButton(image: NSImage(systemSymbolName: "gearshape", accessibilityDescription: "Settings") ?? NSImage(), target: app, action: #selector(AppDelegate.showSettings))
        gear.title = "" // AppKit gives image buttons the title "Button"; the theme would draw it
        gear.imagePosition = .imageOnly
        gear.isBordered = false
        gear.imageScaling = .scaleProportionallyDown
        gear.symbolConfiguration = NSImage.SymbolConfiguration(pointSize: 15, weight: .regular)
        gear.identifier = keepColorID
        gear.contentTintColor = .secondaryLabelColor
        gear.toolTip = "Settings (\u{2318},)"
        gear.setAccessibilityLabel("Settings")
        let buttons = NSStackView(views: [compress, extract, NSView(), gear])
        finderButton.target = self
        finderButton.action = #selector(toggleFinder)
        let finderRow = NSStackView(views: [finderStatus, NSView(), finderButton])
        let warn = label("EXPERIMENTAL — keep backups of anything important.", size: 12.5, color: .systemRed, wrap: 460)
        let stack = NSStackView(views: [drop, buttons, finderRow, warn])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 14
        stack.edgeInsets = NSEdgeInsets(top: 18, left: 20, bottom: 16, right: 20)
        for v in [drop, buttons, finderRow] {
            v.translatesAutoresizingMaskIntoConstraints = false
            v.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -40).isActive = true
        }
        drop.heightAnchor.constraint(equalToConstant: 220).isActive = true
        window.contentView = stack
        Themer.apply(window)
        window.center()
        refreshFinder()
    }

    func show() {
        refreshFinder()
        Themer.apply(window)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    enum FinderMenu { case notRegistered, otherCopy(String), off, on }

    static var ownExtension: URL { Bundle.main.bundleURL.appendingPathComponent("Contents/PlugIns/PackRatFinder.appex") }

    /// The Finder menu's state, from pluginkit ("+" = enabled, and the path of the registered copy).
    static func finderMenu() -> FinderMenu {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/pluginkit")
        p.arguments = ["-m", "-v", "-i", finderExtensionID]
        let out = Pipe()
        p.standardOutput = out
        guard (try? p.run()) != nil else { return .notRegistered }
        p.waitUntilExit()
        let s = String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        guard let line = s.split(separator: "\n").first(where: { $0.contains(finderExtensionID) }) else { return .notRegistered }
        let path = line.split(separator: "\t").last.map { String($0).trimmingCharacters(in: .whitespaces) } ?? ""
        if !path.isEmpty && URL(fileURLWithPath: path).standardizedFileURL.path != ownExtension.standardizedFileURL.path {
            return .otherCopy(path)
        }
        return line.hasPrefix("+") ? .on : .off
    }

    private func refreshFinder() {
        switch MainWindow.finderMenu() {
        case .on:
            finderStatus.stringValue = "Finder right-click menu: on"
            finderButton.title = "Turn off"
        case .off:
            finderStatus.stringValue = "Finder right-click menu: off"
            finderButton.title = "Turn on"
        case .notRegistered:
            finderStatus.stringValue = "Finder right-click menu: not switched on yet"
            finderButton.title = "Turn on"
        case .otherCopy:
            finderStatus.stringValue = "Finder right-click menu: comes from another copy of PackRat"
            finderButton.title = "Use this copy"
        }
        Themer.apply(window, resize: false)
    }

    /// Register this copy's Finder menu and switch it on (or switch it off).
    static func switchFinderMenu(on: Bool) {
        let ext = ownExtension
        var cmds: [[String]]
        switch finderMenu() {
        case .on where !on, .off where !on: cmds = [["-e", "ignore", "-i", finderExtensionID]]
        case .otherCopy(let other) where on: cmds = [["-r", other], ["-a", ext.path], ["-e", "use", "-i", finderExtensionID]]
        case .on: cmds = []
        default: cmds = on ? [["-a", ext.path], ["-e", "use", "-i", finderExtensionID]] : []
        }
        for c in cmds {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/pluginkit")
            p.arguments = c
            try? p.run()
            p.waitUntilExit()
        }
        showServices(!on)
    }

    /// PackRat's Services (Add to .zip, Add to Archive…, Extract Here, Extract to Folder) are the
    /// fallback when the PackRat ▸ Finder menu is off. With it on they would show twice in the
    /// right-click menu, so they are hidden then: the same switch as System Settings › Keyboard ›
    /// Keyboard Shortcuts › Services (pbs's NSServicesStatus).
    static func showServices(_ show: Bool) {
        guard let services = Bundle.main.object(forInfoDictionaryKey: "NSServices") as? [[String: Any]],
              let id = Bundle.main.bundleIdentifier, let pbs = UserDefaults(suiteName: "pbs") else { return }
        var status = pbs.dictionary(forKey: "NSServicesStatus") ?? [:]
        for s in services {
            guard let item = (s["NSMenuItem"] as? [String: String])?["default"], let msg = s["NSMessage"] as? String else { continue }
            let modes: [String: Bool] = ["ContextMenu": show, "ServicesMenu": show, "FinderPreview": show, "TouchBar": show]
            status["\(id) - \(item) - \(msg)"] = ["enabled_context_menu": show, "enabled_services_menu": show, "presentation_modes": modes] as [String: Any]
        }
        pbs.set(status, forKey: "NSServicesStatus")
        pbs.synchronize()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/System/Library/CoreServices/pbs")
        p.arguments = ["-update"]
        try? p.run()
    }

    @objc private func toggleFinder() {
        let turnOn: Bool
        if case .on = MainWindow.finderMenu() { turnOn = false } else { turnOn = true }
        UserDefaults.standard.set(turnOn, forKey: "finderMenuWanted")
        MainWindow.switchFinderMenu(on: turnOn)
        // Finder starts the menu extension the next time you right-click
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { self.refreshFinder() }
    }

    @objc private func compress() {
        let p = NSOpenPanel()
        p.allowsMultipleSelection = true
        p.canChooseDirectories = true
        p.prompt = "Compress"
        if p.runModal() == .OK { app?.addDialog(p.urls) }
    }

    @objc private func extract() {
        let p = NSOpenPanel()
        p.allowsMultipleSelection = true
        p.prompt = "Extract"
        p.allowedContentTypes = []
        if p.runModal() == .OK { app?.perform(.extractToFolder, p.urls) }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
