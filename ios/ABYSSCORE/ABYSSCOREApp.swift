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
    #if DEBUG
    @State private var previewDismissed = false
    #endif
    var body: some View {
        Group {
            #if DEBUG
            if ProcessInfo.processInfo.arguments.contains("--purchase-preview") && !previewDismissed {
                PurchaseView(accountID:"",dark:ProcessInfo.processInfo.arguments.contains("--dark"),preview:true,back:{previewDismissed=true},devices:{previewDismissed=true},changed:{})
            } else if ProcessInfo.processInfo.arguments.contains("--devices-preview") && !previewDismissed {
                DeviceManagerView(accountID:"",dark:ProcessInfo.processInfo.arguments.contains("--dark"),preview:true,back:{previewDismissed=true},changed:{})
            } else if ProcessInfo.processInfo.arguments.contains("--home-preview") && !previewDismissed {
                HomeView(previewSubscribed:!ProcessInfo.processInfo.arguments.contains("--empty"),previewDark:ProcessInfo.processInfo.arguments.contains("--dark")) { previewDismissed=true }
            } else if ready { RegistrationView() }
            else { StartupView() }
            #else
            if ready { RegistrationView() }
            else { StartupView() }
            #endif
        }
        .font(.manrope(size: 17))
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
