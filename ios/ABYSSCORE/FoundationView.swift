import SwiftUI

/// Технический стартовый экран до реализации пользовательских макетов.
struct FoundationView: View {
    var body: some View {
        VStack(spacing: 24) {
            Text("ABYSSCORE")
                .font(.largeTitle.bold())
                .accessibilityAddTraits(.isHeader)
            Text("Начальный каркас приложения.\nVPN пока не подключён.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
