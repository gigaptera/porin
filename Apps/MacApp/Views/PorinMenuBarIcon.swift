import AppKit

/// Vector template image for the macOS menu bar extra drawn with exact 1:1 paths from `Resources/AppIcon.icon`.
@MainActor
enum PorinMenuBarIcon {
    private static let rawPath: CGPath = {
        let path = CGMutablePath()
        // 01-outer-aperture.svg
        path.move(to: CGPoint(x: 863.9200, y: 404.4100))
        path.addCurve(to: CGPoint(x: 701.5323, y: 827.4389), control1: CGPoint(x: 913.3152, y: 565.9777), control2: CGPoint(x: 846.3507, y: 740.4238))
        path.addCurve(to: CGPoint(x: 251.7839, y: 772.2161), control1: CGPoint(x: 556.7139, y: 914.4540), control2: CGPoint(x: 371.2494, y: 891.6815))
        path.addCurve(to: CGPoint(x: 196.5611, y: 322.4677), control1: CGPoint(x: 132.3185, y: 652.7506), control2: CGPoint(x: 109.5460, y: 467.2861))
        path.addCurve(to: CGPoint(x: 619.5900, y: 160.0800), control1: CGPoint(x: 283.5762, y: 177.6493), control2: CGPoint(x: 458.0223, y: 110.6848))
        path.addCurve(to: CGPoint(x: 636.8550, y: 192.5450), control1: CGPoint(x: 633.3226, y: 164.2774), control2: CGPoint(x: 641.0524, y: 178.8124))
        path.addCurve(to: CGPoint(x: 604.3900, y: 209.8100), control1: CGPoint(x: 632.6576, y: 206.2776), control2: CGPoint(x: 618.1226, y: 214.0074))
        path.addCurve(to: CGPoint(x: 241.1341, y: 349.2486), control1: CGPoint(x: 465.6524, y: 167.3926), control2: CGPoint(x: 315.8548, y: 224.8935))
        path.addCurve(to: CGPoint(x: 288.5526, y: 735.4474), control1: CGPoint(x: 166.4134, y: 473.6037), control2: CGPoint(x: 185.9676, y: 632.8624))
        path.addCurve(to: CGPoint(x: 674.7514, y: 782.8659), control1: CGPoint(x: 391.1376, y: 838.0324), control2: CGPoint(x: 550.3963, y: 857.5866))
        path.addCurve(to: CGPoint(x: 814.1900, y: 419.6100), control1: CGPoint(x: 799.1065, y: 708.1452), control2: CGPoint(x: 856.6074, y: 558.3476))
        path.addCurve(to: CGPoint(x: 831.4550, y: 387.1450), control1: CGPoint(x: 809.9926, y: 405.8774), control2: CGPoint(x: 817.7224, y: 391.3424))
        path.addCurve(to: CGPoint(x: 863.9200, y: 404.4100), control1: CGPoint(x: 845.1876, y: 382.9476), control2: CGPoint(x: 859.7226, y: 390.6774))
        path.closeSubpath()
        // 02-porin-walls.svg
        path.move(to: CGPoint(x: 250.6400, y: 530.2800))
        path.addCurve(to: CGPoint(x: 326.7397, y: 326.7397), control1: CGPoint(x: 245.3484, y: 454.6163), control2: CGPoint(x: 273.1067, y: 380.3726))
        path.addCurve(to: CGPoint(x: 530.2800, y: 250.6400), control1: CGPoint(x: 380.3726, y: 273.1067), control2: CGPoint(x: 454.6163, y: 245.3484))
        path.addCurve(to: CGPoint(x: 568.7754, y: 295.4322), control1: CGPoint(x: 553.2157, y: 252.5040), control2: CGPoint(x: 570.3809, y: 272.4769))
        path.addCurve(to: CGPoint(x: 524.4200, y: 334.4300), control1: CGPoint(x: 567.1700, y: 318.3874), control2: CGPoint(x: 547.3919, y: 335.7766))
        path.addCurve(to: CGPoint(x: 386.1309, y: 386.1309), control1: CGPoint(x: 473.0130, y: 330.8331), control2: CGPoint(x: 422.5700, y: 349.6917))
        path.addCurve(to: CGPoint(x: 334.4300, y: 524.4200), control1: CGPoint(x: 349.6917, y: 422.5700), control2: CGPoint(x: 330.8331, y: 473.0130))
        path.addCurve(to: CGPoint(x: 295.4322, y: 568.7754), control1: CGPoint(x: 335.7766, y: 547.3919), control2: CGPoint(x: 318.3874, y: 567.1700))
        path.addCurve(to: CGPoint(x: 250.6400, y: 530.2800), control1: CGPoint(x: 272.4769, y: 570.3809), control2: CGPoint(x: 252.5040, y: 553.2157))
        path.closeSubpath()
        path.move(to: CGPoint(x: 773.3600, y: 493.7200))
        path.addCurve(to: CGPoint(x: 697.2603, y: 697.2603), control1: CGPoint(x: 778.6516, y: 569.3837), control2: CGPoint(x: 750.8933, y: 643.6274))
        path.addCurve(to: CGPoint(x: 493.7200, y: 773.3600), control1: CGPoint(x: 643.6274, y: 750.8933), control2: CGPoint(x: 569.3837, y: 778.6516))
        path.addCurve(to: CGPoint(x: 455.2246, y: 728.5678), control1: CGPoint(x: 470.7843, y: 771.4960), control2: CGPoint(x: 453.6191, y: 751.5231))
        path.addCurve(to: CGPoint(x: 499.5800, y: 689.5700), control1: CGPoint(x: 456.8300, y: 705.6126), control2: CGPoint(x: 476.6081, y: 688.2234))
        path.addCurve(to: CGPoint(x: 637.8691, y: 637.8691), control1: CGPoint(x: 550.9870, y: 693.1669), control2: CGPoint(x: 601.4300, y: 674.3083))
        path.addCurve(to: CGPoint(x: 689.5700, y: 499.5800), control1: CGPoint(x: 674.3083, y: 601.4300), control2: CGPoint(x: 693.1669, y: 550.9870))
        path.addCurve(to: CGPoint(x: 728.5678, y: 455.2246), control1: CGPoint(x: 688.2234, y: 476.6081), control2: CGPoint(x: 705.6126, y: 456.8300))
        path.addCurve(to: CGPoint(x: 773.3600, y: 493.7200), control1: CGPoint(x: 751.5231, y: 453.6191), control2: CGPoint(x: 771.4960, y: 470.7843))
        path.closeSubpath()
        // 03-handoff-arrow.svg
        path.move(to: CGPoint(x: 460.3500, y: 600.4200))
        path.addCurve(to: CGPoint(x: 442.7000, y: 607.7312), control1: CGPoint(x: 455.6690, y: 605.1013), control2: CGPoint(x: 449.3201, y: 607.7312))
        path.addCurve(to: CGPoint(x: 425.0500, y: 600.4200), control1: CGPoint(x: 436.0799, y: 607.7312), control2: CGPoint(x: 429.7310, y: 605.1013))
        path.addLine(to: CGPoint(x: 423.5800, y: 598.9500))
        path.addCurve(to: CGPoint(x: 416.2688, y: 581.3000), control1: CGPoint(x: 418.8987, y: 594.2690), control2: CGPoint(x: 416.2688, y: 587.9201))
        path.addCurve(to: CGPoint(x: 423.5800, y: 563.6500), control1: CGPoint(x: 416.2688, y: 574.6799), control2: CGPoint(x: 418.8987, y: 568.3310))
        path.addLine(to: CGPoint(x: 663.0500, y: 324.1800))
        path.addCurve(to: CGPoint(x: 667.3607, y: 312.0624), control1: CGPoint(x: 666.2335, y: 320.9930), control2: CGPoint(x: 667.8162, y: 316.5440))
        path.addCurve(to: CGPoint(x: 660.7000, y: 301.0600), control1: CGPoint(x: 666.9051, y: 307.5809), control2: CGPoint(x: 664.4597, y: 303.5413))
        path.addLine(to: CGPoint(x: 641.4900, y: 288.3800))
        path.addCurve(to: CGPoint(x: 636.0153, y: 274.1412), control1: CGPoint(x: 636.8172, y: 285.2854), control2: CGPoint(x: 634.6194, y: 279.5691))
        path.addCurve(to: CGPoint(x: 647.6800, y: 264.3100), control1: CGPoint(x: 637.4112, y: 268.7132), control2: CGPoint(x: 642.0940, y: 264.7664))
        path.addLine(to: CGPoint(x: 746.0000, y: 256.4800))
        path.addCurve(to: CGPoint(x: 761.7249, y: 262.2751), control1: CGPoint(x: 751.8372, y: 256.0166), control2: CGPoint(x: 757.5843, y: 258.1346))
        path.addCurve(to: CGPoint(x: 767.5200, y: 278.0000), control1: CGPoint(x: 765.8654, y: 266.4157), control2: CGPoint(x: 767.9834, y: 272.1628))
        path.addLine(to: CGPoint(x: 759.6900, y: 376.3200))
        path.addCurve(to: CGPoint(x: 749.8588, y: 387.9847), control1: CGPoint(x: 759.2336, y: 381.9060), control2: CGPoint(x: 755.2868, y: 386.5888))
        path.addCurve(to: CGPoint(x: 735.6200, y: 382.5100), control1: CGPoint(x: 744.4309, y: 389.3806), control2: CGPoint(x: 738.7146, y: 387.1828))
        path.addLine(to: CGPoint(x: 722.9400, y: 363.3000))
        path.addCurve(to: CGPoint(x: 711.9376, y: 356.6393), control1: CGPoint(x: 720.4587, y: 359.5403), control2: CGPoint(x: 716.4191, y: 357.0949))
        path.addCurve(to: CGPoint(x: 699.8200, y: 360.9500), control1: CGPoint(x: 707.4560, y: 356.1838), control2: CGPoint(x: 703.0070, y: 357.7665))
        path.addLine(to: CGPoint(x: 460.3500, y: 600.4200))
        path.closeSubpath()
        // 04-origin-orb.svg
        path.addEllipse(in: CGRect(x: 308.0900, y: 607.9100, width: 108.0000, height: 108.0000))
        return path.copy() ?? path
    }()

    static func templateImage() -> NSImage {
        let size = NSSize(width: 18, height: 18)
        let image = NSImage(size: size, flipped: true) { _ in
            guard let ctx = NSGraphicsContext.current?.cgContext else {
                return false
            }
            // Exact 736x736 motif bounds ([144...880] centered at 512,512) scaled into 16x16 centered in 18x18 pt.
            let scale: CGFloat = 16.0 / 736.0
            ctx.saveGState()
            ctx.translateBy(x: 9.0, y: 9.0)
            ctx.scaleBy(x: scale, y: scale)
            ctx.translateBy(x: -512.0, y: -512.0)
            ctx.addPath(rawPath)
            ctx.setFillColor(NSColor.black.cgColor)
            ctx.fillPath()
            ctx.restoreGState()
            return true
        }
        image.isTemplate = true
        return image
    }
}
