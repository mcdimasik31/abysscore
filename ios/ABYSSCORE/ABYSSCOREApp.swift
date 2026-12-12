import SwiftUI

@main
struct ABYSSCOREApp: App {
    var body: some Scene {
        WindowGroup { EntryView() }
    }
}
private struct EntryView: View {
    @AppStorage("appearance") private var appearance = "system"
    @State private var ready = false
    var body: some View {
        Group {
            if ready { RegistrationView() }
            else { StartupView() }
        }
        .preferredColorScheme(appearance == "dark" ? .dark : appearance == "light" ? .light : nil)
        .task {
            guard !ready else { return }
            do {
                try await Task.sleep(nanoseconds: 1_000_000_000)
                ready = true
            } catch { }
        }
    }
}
