import AppKit
let out = CommandLine.arguments[1]
for (px, name) in [(16,"16x16"),(32,"16x16@2x"),(32,"32x32"),(64,"32x32@2x"),(128,"128x128"),(256,"128x128@2x"),(256,"256x256"),(512,"256x256@2x"),(512,"512x512"),(1024,"512x512@2x")] {
    let r = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: r)
    let s = CGFloat(px) / 1024
    func box(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat, _ rad: CGFloat, _ c: NSColor) { c.setFill(); NSBezierPath(roundedRect: NSRect(x: x*s, y: y*s, width: w*s, height: h*s), xRadius: rad*s, yRadius: rad*s).fill() }
    box(100, 100, 824, 824, 185, NSColor(srgbRed: 0.09, green: 0.27, blue: 0.42, alpha: 1))
    box(212, 322, 600, 380, 44, NSColor(srgbRed: 0.93, green: 0.96, blue: 0.97, alpha: 1))
    box(272, 462, 130, 104, 20, NSColor(srgbRed: 0.85, green: 0.65, blue: 0.25, alpha: 1))
    for (y, w) in [(570.0, 270.0), (500, 210), (430, 240)] { box(470, y, w, 30, 15, NSColor(srgbRed: 0.45, green: 0.6, blue: 0.7, alpha: 1)) }
    try! r.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: "\(out)/icon_\(name).png"))
}
