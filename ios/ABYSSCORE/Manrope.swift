import SwiftUI

enum ManropeWeight: String {
    case extraLight = "ExtraLight"
    case light = "Light"
    case regular = "Regular"
    case medium = "Medium"
    case semibold = "SemiBold"
    case bold = "Bold"
    case extraBold = "ExtraBold"
}

extension Font {
    static func manrope(size: CGFloat, weight: ManropeWeight = .regular) -> Font {
        .custom("Manrope-" + weight.rawValue, size: size, relativeTo: .body)
    }
    // Canvas/design-space artwork is scaled by its containing geometry, not twice by Dynamic Type.
    static func manropeFixed(size: CGFloat, weight: ManropeWeight = .regular) -> Font {
        .custom("Manrope-" + weight.rawValue, fixedSize: size)
    }
}
