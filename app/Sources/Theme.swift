// SPDX-License-Identifier: GPL-3.0-or-later
// Settings (UserDefaults) and themes: System, Light, Dark, Dark Blue, Matrix; text size.
import Cocoa

enum ThemeName: String, CaseIterable {
    case system, light, dark, darkBlue, matrix
    var title: String {
        switch self {
        case .system: return "System (follows macOS)"
        case .light: return "Light"
        case .dark: return "Dark"
        case .darkBlue: return "Dark Blue"
        case .matrix: return "Matrix"
        }
    }
}

enum TextSize: Int, CaseIterable {
    case small = 0, normal, large, extraLarge
    var title: String { ["Small", "Normal", "Large", "Extra Large"][rawValue] }
    var scale: CGFloat { [0.9, 1.0, 1.2, 1.4][rawValue] }
}

extension Notification.Name {
    static let packRatSettingsChanged = Notification.Name("PackRatSettingsChanged")
}

enum Settings {
    private static let d = UserDefaults.standard
    static var theme: ThemeName {
        get { ThemeName(rawValue: d.string(forKey: "theme") ?? "") ?? .system }
        set { d.set(newValue.rawValue, forKey: "theme"); changed() }
    }
    static var textSize: TextSize {
        get { TextSize(rawValue: d.object(forKey: "textSize") as? Int ?? 1) ?? .normal }
        set { d.set(newValue.rawValue, forKey: "textSize"); changed() }
    }
    /// Default format in "Add to Archive" ("zip", "7z", …).
    static var defaultFormat: String {
        get { d.string(forKey: "defaultFormat") ?? "zip" }
        set { d.set(newValue, forKey: "defaultFormat"); changed(); broadcastChecksumMenu() }
    }
    /// Default compression level (0 store … 9 ultra; 5 normal), also used by the quick Finder item.
    static var defaultLevel: Int {
        get { d.object(forKey: "defaultLevel") as? Int ?? 5 }
        set { d.set(newValue, forKey: "defaultLevel"); changed() }
    }
    /// Leave .DS_Store and ._ files out of new archives.
    static var skipMacFiles: Bool {
        get { d.object(forKey: "skipMacFiles") as? Bool ?? true }
        set { d.set(newValue, forKey: "skipMacFiles"); changed() }
    }
    /// Put tags, comments, resource forks… from "._" / "__MACOSX" entries back onto files.
    /// Checksum items (CRC-32, SHA-256, …) in the Finder menu and File menu. Off by default.
    static var checksumMenu: Bool {
        get { d.object(forKey: "checksumMenu") as? Bool ?? false }
        set { d.set(newValue, forKey: "checksumMenu"); changed(); broadcastChecksumMenu() }
    }

    /// "Extract to name/": no extra folder around an archive's single folder or file.
    static var smartExtract: Bool {
        get { d.object(forKey: "smartExtract") as? Bool ?? true }
        set { d.set(newValue, forKey: "smartExtract"); changed() }
    }

    static var restoreMacExtras: Bool {
        get { d.object(forKey: "restoreMacExtras") as? Bool ?? true }
        set { d.set(newValue, forKey: "restoreMacExtras"); changed() }
    }
    private static func changed() {
        NotificationCenter.default.post(name: .packRatSettingsChanged, object: nil)
    }
}

/// Colours and fonts of a theme. nil = leave macOS's own.
struct Theme {
    var appearance: NSAppearance.Name?
    var background: NSColor?
    var text: NSColor?
    var secondary: NSColor?
    var field: NSColor?
    var accent: NSColor?
    var monospaced = false

    static var current: Theme {
        switch Settings.theme {
        case .system: return Theme()
        case .light: return Theme(appearance: .aqua)
        case .dark: return Theme(appearance: .darkAqua)
        case .darkBlue:
            return Theme(appearance: .darkAqua,
                         background: NSColor(srgbRed: 0.05, green: 0.11, blue: 0.22, alpha: 1),
                         text: NSColor(srgbRed: 0.90, green: 0.94, blue: 0.98, alpha: 1),
                         secondary: NSColor(srgbRed: 0.62, green: 0.72, blue: 0.85, alpha: 1),
                         field: NSColor(srgbRed: 0.09, green: 0.18, blue: 0.33, alpha: 1),
                         accent: NSColor(srgbRed: 0.40, green: 0.68, blue: 1.0, alpha: 1))
        case .matrix:
            return Theme(appearance: .darkAqua,
                         background: .black,
                         text: NSColor(srgbRed: 0.0, green: 1.0, blue: 0.25, alpha: 1),
                         secondary: NSColor(srgbRed: 0.0, green: 0.70, blue: 0.20, alpha: 1),
                         field: NSColor(srgbRed: 0.0, green: 0.10, blue: 0.03, alpha: 1),
                         accent: NSColor(srgbRed: 0.3, green: 1.0, blue: 0.45, alpha: 1),
                         monospaced: true)
        }
    }
}

/// The size each view's font was created with (so text size can change again later).
private let baseSizes = NSMapTable<NSView, NSNumber>(keyOptions: .weakMemory, valueOptions: .strongMemory)
/// Views whose colour is part of their meaning (warnings): keep it.
let keepColorID = NSUserInterfaceItemIdentifier("keep-color")
/// Secondary (dimmer) text.
let secondaryID = NSUserInterfaceItemIdentifier("secondary")

enum Themer {
    static func font(_ f: NSFont?, base: CGFloat, theme: Theme) -> NSFont {
        let size = base * Settings.textSize.scale
        let bold = f?.fontDescriptor.symbolicTraits.contains(.bold) ?? false
        if theme.monospaced {
            return NSFont.monospacedSystemFont(ofSize: size, weight: bold ? .bold : .regular)
        }
        return bold ? .boldSystemFont(ofSize: size) : .systemFont(ofSize: size)
    }

    /// Apply the current theme and text size to a window (and grow it if the text needs room).
    static func apply(_ w: NSWindow, resize: Bool = true) {
        let t = Theme.current
        w.appearance = t.appearance.flatMap { NSAppearance(named: $0) }
        w.backgroundColor = t.background ?? .windowBackgroundColor
        if let v = w.contentView {
            walk(v, t)
            if resize {
                v.layoutSubtreeIfNeeded()
                let fit = v.fittingSize
                let cur = w.contentRect(forFrameRect: w.frame).size
                // grow for bigger text, but never wider than is sensible (or than the screen)
                let screenW = (w.screen ?? NSScreen.main)?.visibleFrame.width ?? 1200
                let maxW = min(screenW - 80, 640 * Settings.textSize.scale)
                w.setContentSize(NSSize(width: min(max(cur.width, fit.width), max(cur.width, maxW)), height: max(fit.height, 10)))
            }
        }
    }

    /// Colours only (for alerts, whose layout macOS manages).
    static func applyColors(_ w: NSWindow) {
        let t = Theme.current
        w.appearance = t.appearance.flatMap { NSAppearance(named: $0) }
        if let bg = t.background { w.backgroundColor = bg }
        if let v = w.contentView { walk(v, t, fonts: false) }
    }

    private static func walk(_ v: NSView, _ t: Theme, fonts: Bool = true) {
        if let f = v as? NSTextField {
            if fonts {
                let base = baseSizes.object(forKey: f)?.doubleValue ?? Double(f.font?.pointSize ?? 13)
                baseSizes.setObject(NSNumber(value: base), forKey: f)
                f.font = font(f.font, base: CGFloat(base), theme: t)
            }
            if f.identifier != keepColorID {
                if f.isEditable || f is NSSecureTextField {
                    f.textColor = t.text ?? .textColor
                    if let bg = t.field {
                        f.drawsBackground = true
                        f.backgroundColor = bg
                    } else {
                        f.backgroundColor = .textBackgroundColor
                    }
                } else {
                    f.textColor = f.identifier == secondaryID ? (t.secondary ?? .secondaryLabelColor) : (t.text ?? .labelColor)
                }
            }
        } else if let b = v as? NSButton, !(v is NSPopUpButton) {
            if fonts {
                let base = baseSizes.object(forKey: b)?.doubleValue ?? Double(b.font?.pointSize ?? 13)
                baseSizes.setObject(NSNumber(value: base), forKey: b)
                b.font = font(b.font, base: CGFloat(base), theme: t)
            }
            let title = b.title
            if let c = t.text, !title.isEmpty {
                b.attributedTitle = NSAttributedString(string: title, attributes: [.foregroundColor: c, .font: b.font ?? NSFont.systemFont(ofSize: 13)])
            } else if !title.isEmpty {
                b.attributedTitle = NSAttributedString(string: title, attributes: [.font: b.font ?? NSFont.systemFont(ofSize: 13)])
            }
            if b.identifier == keepColorID {
                b.contentTintColor = t.secondary ?? .secondaryLabelColor
            } else if let a = t.accent { b.contentTintColor = a } else { b.contentTintColor = nil }
        } else if let p = v as? NSPopUpButton {
            if fonts {
                let base = baseSizes.object(forKey: p)?.doubleValue ?? Double(p.font?.pointSize ?? 13)
                baseSizes.setObject(NSNumber(value: base), forKey: p)
                p.font = font(p.font, base: CGFloat(base), theme: t)
            }
        } else if let tv = v as? NSTextView {
            tv.textColor = t.text ?? .textColor
            tv.backgroundColor = t.background ?? .textBackgroundColor
            if fonts, let s = tv.textStorage {
                let base = baseSizes.object(forKey: tv)?.doubleValue ?? 13
                baseSizes.setObject(NSNumber(value: base), forKey: tv)
                s.addAttribute(.font, value: font(nil, base: CGFloat(base), theme: t), range: NSRange(location: 0, length: s.length))
                s.addAttribute(.foregroundColor, value: t.text ?? NSColor.textColor, range: NSRange(location: 0, length: s.length))
            }
        } else if let sv = v as? NSScrollView {
            sv.drawsBackground = t.background != nil
            if let bg = t.background { sv.backgroundColor = bg }
        }
        v.needsDisplay = true
        for s in v.subviews { walk(s, t, fonts: fonts) }
    }
}
