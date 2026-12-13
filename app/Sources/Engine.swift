// SPDX-License-Identifier: GPL-3.0-or-later
// Runs the bundled `packrat` command-line engine with --json and turns its output into events.
import Foundation

/// One JSON event from the engine ({"event": "progress", ...}).
typealias EngineEvent = [String: Any]

final class EngineRun {
    private let process = Process()
    private let input = Pipe()
    private let output = Pipe()
    private var buffer = Data()
    private var stderrText = ""
    var onEvent: ((EngineEvent) -> Void)?
    var onExit: ((Int32, String) -> Void)?

    /// The engine inside the app bundle. (Not "packrat": Mac disks ignore case, and "PackRat" is the app.)
    static var tool: URL {
        Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/packrat-engine")
    }

    init(_ args: [String], password: String?) {
        process.executableURL = EngineRun.tool
        process.arguments = args + ["--json"] + (password != nil ? ["--password-stdin"] : [])
        process.standardInput = input
        process.standardOutput = output
        let err = Pipe()
        process.standardError = err
        err.fileHandleForReading.readabilityHandler = { [weak self] h in
            if let s = String(data: h.availableData, encoding: .utf8) { self?.stderrText += s }
        }
        output.fileHandleForReading.readabilityHandler = { [weak self] h in
            let d = h.availableData
            guard let self = self, !d.isEmpty else { return }
            DispatchQueue.main.async { self.feed(d) }
        }
        process.terminationHandler = { [weak self] p in
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.output.fileHandleForReading.readabilityHandler = nil
                self.feed(self.output.fileHandleForReading.readDataToEndOfFile())
                self.onExit?(p.terminationStatus, self.stderrText)
            }
        }
        if let pw = password {
            pendingPassword = pw
        }
    }

    private var pendingPassword: String?

    func start() throws {
        try process.run()
        if let pw = pendingPassword {
            answer(pw)
        }
    }

    private func feed(_ d: Data) {
        buffer.append(d)
        while let nl = buffer.firstIndex(of: 0x0A) {
            let line = buffer[buffer.startIndex..<nl]
            buffer.removeSubrange(buffer.startIndex...nl)
            if let obj = try? JSONSerialization.jsonObject(with: line) as? EngineEvent {
                onEvent?(obj)
            }
        }
    }

    /// Send a line (an answer to a question, or the password).
    func answer(_ s: String) {
        if let d = (s + "\n").data(using: .utf8) { try? input.fileHandleForWriting.write(contentsOf: d) }
    }

    /// Ask the engine to stop (it removes half-done files itself).
    func cancel() {
        if process.isRunning { process.terminate() }
    }
}
