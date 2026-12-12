// SPDX-License-Identifier: GPL-3.0-or-later
// Spike host app: receives packrat:// links from the Finder extension and logs them.
import Cocoa

final class Delegate: NSObject, NSApplicationDelegate {
    func applicationWillFinishLaunching(_ n: Notification) {
        NSAppleEventManager.shared().setEventHandler(self, andSelector: #selector(handle(_:reply:)),
            forEventClass: AEEventClass(kInternetEventClass), andEventID: AEEventID(kAEGetURL))
    }
    @objc func handle(_ e: NSAppleEventDescriptor, reply: NSAppleEventDescriptor) {
        let s = e.paramDescriptor(forKeyword: keyDirectObject)?.stringValue ?? "?"
        let log = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/PackRat-spike.log")
        let line = "\(Date()) \(s)\n"
        if let h = try? FileHandle(forWritingTo: log) { h.seekToEndOfFile(); h.write(line.data(using: .utf8)!); try? h.close() }
        else { try? line.write(to: log, atomically: true, encoding: .utf8) }
    }
}

let app = NSApplication.shared
let d = Delegate()
app.delegate = d
app.setActivationPolicy(.accessory)
app.run()
