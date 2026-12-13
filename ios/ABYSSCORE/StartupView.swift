import SwiftUI

/// Экран запуска по макетам светлой и тёмной темы.
struct StartupView: View {
    @Environment(\.colorScheme) private var colorScheme

    private var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "—"
    }

    var body: some View {
        GeometryReader { geometry in
            let scale = min(geometry.size.width / 1152, geometry.size.height / 2048)
            Canvas { context, size in
                let foreground: Color = colorScheme == .dark ? .white : .black
                var artwork = context
                artwork.translateBy(
                    x: (size.width - 1152 * scale) / 2,
                    y: (size.height - 2048 * scale) / 2
                )
                artwork.scaleBy(x: scale, y: scale)
                artwork.fill(StartupLogo.path, with: .color(foreground))

                var wordmark = artwork
                let name = wordmark.resolve(
                    Text("ABYSSCORE").font(.manropeFixed(size: 100, weight: .extraBold))
                        .foregroundColor(foreground)
                )
                let nameWidth = name.measure(in: CGSize(width: 1152, height: 200)).width
                wordmark.translateBy(x: 576, y: 1216)
                wordmark.scaleBy(x: 600 / max(nameWidth, 1), y: 1)
                wordmark.draw(name, at: .zero, anchor: .center)

                artwork.draw(
                    Text("СВОБОДА БЕЗ ГРАНИЦ")
                        .font(.manropeFixed(size: 38)).foregroundColor(foreground),
                    at: CGPoint(x: 576, y: 1380), anchor: .center
                )
                artwork.draw(
                    Text("ЗАЩИТА БЕЗ УСИЛИЙ")
                        .font(.manropeFixed(size: 38)).foregroundColor(foreground),
                    at: CGPoint(x: 576, y: 1432), anchor: .center
                )
                context.draw(
                    Text("Версия \(version)")
                        .font(.manropeFixed(size: 48 * scale, weight: .light))
                        .foregroundColor(foreground),
                    at: CGPoint(x: size.width / 2, y: size.height * 0.921),
                    anchor: .center
                )
            }
        }
        .background(colorScheme == .dark ? Color.black : Color.white)
        .ignoresSafeArea()
        .statusBarHidden(true)
        .persistentSystemOverlays(.hidden)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("ABYSSCORE. Свобода без границ. Защита без усилий. Версия \(version).")
    }
}

/// Вектор восстановлен по макету; исходные WebP не включены в проект.
enum StartupLogo {
    static var path: Path {
        var path = Path()
        path.move(to: CGPoint(x: 544, y: 662))
        for point in [
            CGPoint(x: 586, y: 662), CGPoint(x: 682, y: 830),
            CGPoint(x: 601, y: 875), CGPoint(x: 568, y: 813),
            CGPoint(x: 512, y: 910), CGPoint(x: 420, y: 949),
            CGPoint(x: 696, y: 838), CGPoint(x: 590, y: 988),
            CGPoint(x: 438, y: 1028), CGPoint(x: 385, y: 1122),
            CGPoint(x: 276, y: 1122)
        ] { path.addLine(to: point) }
        path.closeSubpath()

        path.move(to: CGPoint(x: 629, y: 715))
        path.addLine(to: CGPoint(x: 776, y: 766))
        path.addCurve(to: CGPoint(x: 564, y: 1125),
                      control1: CGPoint(x: 770, y: 930), control2: CGPoint(x: 692, y: 1071))
        path.addCurve(to: CGPoint(x: 446, y: 1043),
                      control1: CGPoint(x: 520, y: 1110), control2: CGPoint(x: 478, y: 1080))
        path.addLine(to: CGPoint(x: 503, y: 1027))
        path.addCurve(to: CGPoint(x: 564, y: 1071),
                      control1: CGPoint(x: 520, y: 1047), control2: CGPoint(x: 540, y: 1060))
        path.addCurve(to: CGPoint(x: 725, y: 801),
                      control1: CGPoint(x: 665, y: 1014), control2: CGPoint(x: 718, y: 920))
        path.addLine(to: CGPoint(x: 665, y: 778))
        path.closeSubpath()

        path.move(to: CGPoint(x: 762, y: 930))
        path.addLine(to: CGPoint(x: 877, y: 1122))
        path.addLine(to: CGPoint(x: 765, y: 1122))
        path.addLine(to: CGPoint(x: 710, y: 1029))
        path.closeSubpath()
        return path
    }
}
