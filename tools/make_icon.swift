// SPDX-License-Identifier: GPL-3.0-or-later
// Draws PackRat's app icon (our own artwork): a rat peeking out of a cardboard box, on a warm
// Mac-style rounded square.   swift tools/make_icon.swift assets/icon_1024.png
import AppKit

let out = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "icon_1024.png"
let S: CGFloat = 1024
let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(S), pixelsHigh: Int(S), bitsPerSample: 8, samplesPerPixel: 4,
                           hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.saveGraphicsState()
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
let ctx = NSGraphicsContext.current!.cgContext
func rgb(_ r: Int, _ g: Int, _ b: Int, _ a: CGFloat = 1) -> NSColor { NSColor(srgbRed: CGFloat(r) / 255, green: CGFloat(g) / 255, blue: CGFloat(b) / 255, alpha: a) }
func oval(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat) -> NSBezierPath { NSBezierPath(ovalIn: NSRect(x: x - w / 2, y: y - h / 2, width: w, height: h)) }

// 1. background squircle
let body = NSRect(x: 100, y: 100, width: 824, height: 824)
let sq = NSBezierPath(roundedRect: body, xRadius: 185, yRadius: 185)
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 28, color: NSColor(white: 0, alpha: 0.35).cgColor)
rgb(230, 140, 50).setFill(); sq.fill()
ctx.restoreGState()
ctx.saveGState(); sq.addClip()
NSGradient(colors: [rgb(255, 196, 92), rgb(240, 140, 48), rgb(205, 92, 36)], atLocations: [0, 0.55, 1], colorSpace: .sRGB)!.draw(in: body, angle: 270)
NSGradient(colors: [NSColor(white: 1, alpha: 0.22), NSColor(white: 1, alpha: 0)])!.draw(in: NSRect(x: 100, y: 600, width: 824, height: 324), angle: 270)
ctx.restoreGState()

// 2. the rat (behind the box front): head, ears, eyes, nose, whiskers, paws on the edge
let grey = rgb(150, 152, 160), dark = rgb(70, 72, 82), pink = rgb(246, 160, 170)
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -6), blur: 14, color: NSColor(white: 0, alpha: 0.3).cgColor)
grey.setFill()
oval(392, 650, 150, 150).fill(); oval(632, 650, 150, 150).fill() // ears
oval(512, 560, 300, 250).fill() // head
ctx.restoreGState()
pink.setFill(); oval(392, 652, 92, 92).fill(); oval(632, 652, 92, 92).fill()
rgb(190, 192, 200).setFill(); oval(512, 515, 170, 120).fill() // muzzle
dark.setFill(); oval(450, 585, 38, 44).fill(); oval(574, 585, 38, 44).fill() // eyes
NSColor.white.setFill(); oval(458, 595, 12, 12).fill(); oval(582, 595, 12, 12).fill()
pink.setFill(); oval(512, 532, 46, 34).fill() // nose
dark.setStroke()
for (y, dy) in [(510.0, 8.0), (495.0, -6.0)] {
    let l = NSBezierPath(); l.lineWidth = 5; l.lineCapStyle = .round
    l.move(to: NSPoint(x: 470, y: y)); l.line(to: NSPoint(x: 330, y: y + dy)); l.stroke()
    let r = NSBezierPath(); r.lineWidth = 5; r.lineCapStyle = .round
    r.move(to: NSPoint(x: 554, y: y)); r.line(to: NSPoint(x: 694, y: y + dy)); r.stroke()
}

// 3. the box: front face, darker top flap edge, packing tape, label
let box = NSRect(x: 232, y: 210, width: 560, height: 270)
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -14), blur: 24, color: NSColor(white: 0, alpha: 0.35).cgColor)
let front = NSBezierPath(roundedRect: box, xRadius: 26, yRadius: 26)
rgb(196, 140, 84).setFill(); front.fill()
ctx.restoreGState()
ctx.saveGState(); front.addClip()
NSGradient(colors: [rgb(214, 162, 104), rgb(176, 120, 68)])!.draw(in: box, angle: 270)
rgb(150, 100, 54).setFill(); NSRect(x: box.minX, y: box.maxY - 46, width: box.width, height: 46).fill() // rim
rgb(236, 214, 170, 0.9).setFill(); NSRect(x: 482, y: box.minY, width: 60, height: box.height).fill() // tape
ctx.restoreGState()
grey.setFill(); oval(430, 482, 74, 46).fill(); oval(594, 482, 74, 46).fill() // paws on the rim
// little zipper (it's an archiver)
dark.setStroke()
let z = NSBezierPath(); z.lineWidth = 7; z.lineCapStyle = .round
var x: CGFloat = 300
z.move(to: NSPoint(x: x, y: 300))
while x < 430 { z.line(to: NSPoint(x: x + 13, y: 318)); z.line(to: NSPoint(x: x + 26, y: 300)); x += 26 }
z.stroke()
x = 594
z.removeAllPoints(); z.move(to: NSPoint(x: x, y: 300))
while x < 724 { z.line(to: NSPoint(x: x + 13, y: 318)); z.line(to: NSPoint(x: x + 26, y: 300)); x += 26 }
z.stroke()

NSGraphicsContext.restoreGraphicsState()
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: out))
print("wrote \(out)")
