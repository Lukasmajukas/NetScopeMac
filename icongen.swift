// Generates NetScope's app icon (1024×1024 PNG) with Core Graphics:
// a rounded-square dark-blue tile with a Wi-Fi "fan" glyph and two device nodes.
// Usage: icongen <output.png>

import Cocoa

let size = 1024
let cs = CGColorSpaceCreateDeviceRGB()
guard let ctx = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8,
                          bytesPerRow: 0, space: cs,
                          bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else {
    fatalError("could not create context")
}
let S = CGFloat(size)
ctx.clear(CGRect(x: 0, y: 0, width: S, height: S))

// Rounded-square background tile (inset margin, macOS-style) with a vertical gradient.
let inset: CGFloat = 88
let rect = CGRect(x: inset, y: inset, width: S - 2*inset, height: S - 2*inset)
let radius = (S - 2*inset) * 0.225
ctx.saveGState()
ctx.addPath(CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil))
ctx.clip()
let grad = CGGradient(colorsSpace: cs,
                      colors: [CGColor(red: 0.12, green: 0.25, blue: 0.47, alpha: 1),
                               CGColor(red: 0.04, green: 0.10, blue: 0.22, alpha: 1)] as CFArray,
                      locations: [0, 1])!
ctx.drawLinearGradient(grad, start: CGPoint(x: 0, y: S), end: CGPoint(x: 0, y: 0), options: [])
ctx.restoreGState()

// Wi-Fi fan (dot + three arcs), centred horizontally and sitting a touch low.
let cx = S / 2
let cy: CGFloat = 388
let glyph = CGColor(red: 0.56, green: 0.78, blue: 1.0, alpha: 1.0) // soft blue
ctx.setStrokeColor(glyph)
ctx.setLineCap(.round)
let a0 = CGFloat.pi / 180 * 42
let a1 = CGFloat.pi / 180 * 138
let radii: [CGFloat] = [150, 256, 362]
for (i, r) in radii.enumerated() {
    ctx.setLineWidth(56 - CGFloat(i) * 5)
    ctx.beginPath()
    ctx.addArc(center: CGPoint(x: cx, y: cy), radius: r, startAngle: a0, endAngle: a1, clockwise: false)
    ctx.strokePath()
}
ctx.setFillColor(glyph)
ctx.fillEllipse(in: CGRect(x: cx - 42, y: cy - 42, width: 84, height: 84))

// Two "device" nodes resting on the outer arc.
ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.96))
for ang in [57.0, 123.0] {
    let r: CGFloat = 362
    let x = cx + cos(CGFloat.pi / 180 * CGFloat(ang)) * r
    let y = cy + sin(CGFloat.pi / 180 * CGFloat(ang)) * r
    ctx.fillEllipse(in: CGRect(x: x - 27, y: y - 27, width: 54, height: 54))
}

guard let img = ctx.makeImage() else { fatalError("could not render image") }
let rep = NSBitmapImageRep(cgImage: img)
guard let data = rep.representation(using: .png, properties: [:]) else { fatalError("could not encode png") }
let out = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "icon_1024.png"
try! data.write(to: URL(fileURLWithPath: out))
print("wrote \(out)")
