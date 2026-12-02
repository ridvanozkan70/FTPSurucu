import AppKit

let sizes = [16, 32, 64, 128, 256, 512, 1024]

func png(_ size: Int) -> Data {
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: size,
        pixelsHigh: size,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ) else {
        fatalError("bitmap")
    }
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let canvas = NSRect(x: 0, y: 0, width: size, height: size)
    NSColor.clear.setFill()
    canvas.fill()
    let inset = CGFloat(size) * 0.06
    let tile = canvas.insetBy(dx: inset, dy: inset)
    let card = NSBezierPath(roundedRect: tile, xRadius: CGFloat(size) * 0.22, yRadius: CGFloat(size) * 0.22)
    NSColor(calibratedRed: 0.07, green: 0.29, blue: 0.49, alpha: 1).setFill()
    card.fill()

    let white = NSColor.white
    white.setFill()
    white.setStroke()
    let scale = CGFloat(size) / 1024
    let body = NSBezierPath(roundedRect: NSRect(x: 250 * scale, y: 250 * scale, width: 524 * scale, height: 360 * scale), xRadius: 36 * scale, yRadius: 36 * scale)
    body.lineWidth = 34 * scale
    body.stroke()
    let tab = NSBezierPath(roundedRect: NSRect(x: 250 * scale, y: 560 * scale, width: 190 * scale, height: 70 * scale), xRadius: 18 * scale, yRadius: 18 * scale)
    tab.fill()
    let arrow = NSBezierPath()
    arrow.move(to: NSPoint(x: 512 * scale, y: 470 * scale))
    arrow.line(to: NSPoint(x: 512 * scale, y: 330 * scale))
    arrow.move(to: NSPoint(x: 450 * scale, y: 400 * scale))
    arrow.line(to: NSPoint(x: 512 * scale, y: 330 * scale))
    arrow.line(to: NSPoint(x: 574 * scale, y: 400 * scale))
    arrow.lineWidth = 34 * scale
    arrow.lineCapStyle = .round
    arrow.lineJoinStyle = .round
    arrow.stroke()
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:]) ?? Data()
}

let root = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try? FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
let names = [
    16: ["icon_16x16.png"],
    32: ["icon_16x16@2x.png", "icon_32x32.png"],
    64: ["icon_32x32@2x.png"],
    128: ["icon_128x128.png"],
    256: ["icon_128x128@2x.png", "icon_256x256.png"],
    512: ["icon_256x256@2x.png", "icon_512x512.png"],
    1024: ["icon_512x512@2x.png"],
]
for (size, files) in names {
    let data = png(size)
    for file in files {
        try data.write(to: root.appendingPathComponent(file))
    }
}
