#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ASSETS_DIR="$ROOT_DIR/ios/KaisenApp/Assets.xcassets"
ICONSET_DIR="$ASSETS_DIR/AppIcon.appiconset"
MENUBAR_DIR="$ASSETS_DIR/MenuBarIcon.imageset"
SRC="$ICONSET_DIR/AppIcon.png"

if [[ ! -f "$SRC" ]]; then
  echo "error: source icon not found at $SRC" >&2
  exit 1
fi

mkdir -p "$MENUBAR_DIR"

swift - "$SRC" "$ICONSET_DIR" "$MENUBAR_DIR" <<'SWIFT'
import AppKit
import CoreGraphics
import Foundation

let srcPath = CommandLine.arguments[1]
let iconOutDir = CommandLine.arguments[2]
let menuOutDir = CommandLine.arguments[3]

guard let srcImage = NSImage(contentsOfFile: srcPath),
      let cgImage = srcImage.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
    fputs("error: failed to load \(srcPath)\n", stderr)
    exit(1)
}

// 1. Render macOS AppIcon sizes with Apple HIG squircle mask, zoomed glyph, and crisp rim.
let cropFraction: CGFloat = 0.12
let srcW = CGFloat(cgImage.width)
let srcH = CGFloat(cgImage.height)
let cropRect = CGRect(
    x: srcW * cropFraction,
    y: srcH * cropFraction,
    width: srcW * (1.0 - cropFraction * 2.0),
    height: srcH * (1.0 - cropFraction * 2.0)
)
let croppedCG = cgImage.cropping(to: cropRect) ?? cgImage

let sizes = [16, 32, 64, 128, 256, 512, 1024]
for px in sizes {
    let size = CGFloat(px)
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
        data: nil,
        width: px,
        height: px,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else { exit(1) }

    ctx.interpolationQuality = .high
    let inset = size * 0.088
    let rect = CGRect(x: inset, y: inset, width: size - inset * 2, height: size - inset * 2)
    let radius = rect.width * 0.2237
    let path = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
    ctx.saveGState()
    ctx.addPath(path)
    ctx.clip()
    ctx.draw(croppedCG, in: rect)
    ctx.restoreGState()

    // Subtle inner rim so the dark navy squircle reads crisply against dark Docks.
    let strokeW = max(1.0, size * 0.008)
    let rimRect = rect.insetBy(dx: strokeW * 0.5, dy: strokeW * 0.5)
    let rimPath = CGPath(roundedRect: rimRect, cornerWidth: radius - strokeW * 0.5, cornerHeight: radius - strokeW * 0.5, transform: nil)
    ctx.setStrokeColor(CGColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 0.14))
    ctx.setLineWidth(strokeW)
    ctx.addPath(rimPath)
    ctx.strokePath()

    guard let outCG = ctx.makeImage() else { exit(1) }
    let rep = NSBitmapImageRep(cgImage: outCG)
    guard let png = rep.representation(using: .png, properties: [:]) else { exit(1) }
    try png.write(to: URL(fileURLWithPath: iconOutDir).appendingPathComponent("AppIcon-mac-\(px).png"))
}

// 2. Render crisp monochrome template MenuBarIcon (18pt @1x and @2x) matching Kaisen's glyph.
for (scale, px) in [(1, 18), (2, 36)] {
    let s = CGFloat(px)
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
        data: nil,
        width: px,
        height: px,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else { exit(1) }

    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.setStrokeColor(CGColor(gray: 0.0, alpha: 1.0))
    ctx.setFillColor(CGColor(gray: 0.0, alpha: 1.0))
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)

    // Outer rounded square frame
    let stroke = s * 0.09
    let pad = s * 0.14
    let outer = CGRect(x: pad, y: pad, width: s - pad * 2, height: s - pad * 2)
    let outerPath = CGPath(roundedRect: outer, cornerWidth: s * 0.22, cornerHeight: s * 0.22, transform: nil)
    ctx.setLineWidth(stroke)
    ctx.addPath(outerPath)
    ctx.strokePath()

    // Diagonal Kaisen link line with two endpoint nodes
    let p1 = CGPoint(x: s * 0.30, y: s * 0.30)
    let p2 = CGPoint(x: s * 0.70, y: s * 0.70)
    ctx.setLineWidth(stroke)
    ctx.move(to: p1)
    ctx.addLine(to: p2)
    ctx.strokePath()

    let nodeR = s * 0.085
    for p in [p1, p2] {
        ctx.fillEllipse(in: CGRect(x: p.x - nodeR, y: p.y - nodeR, width: nodeR * 2, height: nodeR * 2))
    }

    guard let outCG = ctx.makeImage() else { exit(1) }
    let rep = NSBitmapImageRep(cgImage: outCG)
    guard let png = rep.representation(using: .png, properties: [:]) else { exit(1) }
    let filename = scale == 1 ? "MenuBarIcon.png" : "MenuBarIcon@2x.png"
    try png.write(to: URL(fileURLWithPath: menuOutDir).appendingPathComponent(filename))
}
print("Generated macOS AppIcon + MenuBarIcon from \(srcPath)")
SWIFT
