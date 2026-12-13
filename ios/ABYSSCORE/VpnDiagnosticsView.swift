import SwiftUI
import UniformTypeIdentifiers

struct VpnDiagnosticsView: View {
    @StateObject private var vpn = VpnController()
    @State private var importing = false
    @State private var fileError = ""
    var body: some View {
        NavigationStack {
            Form {
                Section("Проверка VPN") {
                    Text(vpn.status)
                    if let error = vpn.errorMessage { Text(error) }
                    Text("Получено: \(vpn.stats.rx) байт")
                    Text("Отправлено: \(vpn.stats.tx) байт")
                    Text(vpn.hasProfile ? "Личный профиль сохранён" : "Импортируйте новый личный .conf")
                    if !fileError.isEmpty { Text(fileError) }
                }
                Section {
                    Button("Импортировать .conf") { importing = true }
                        .disabled(vpn.running || vpn.busy)
                    Button(vpn.running ? "Отключить" : "Подключить") {
                        if vpn.running { vpn.disconnect() } else { vpn.connect() }
                    }.disabled(!vpn.hasProfile || vpn.busy)
                    Button("Удалить профиль", role: .destructive) { Task { await vpn.deleteProfile() } }
                        .disabled(vpn.running || vpn.busy || !vpn.hasProfile)
                }
                Text("Это экран проверки подключения. Он не заменяет будущий главный экран.")
            }.font(.manrope(size: 16)).navigationTitle("ABYSSCORE")
        }
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data], allowsMultipleSelection: false) { result in
            do {
                guard let url = try result.get().first else { return }
                let access = url.startAccessingSecurityScopedResource()
                defer { if access { url.stopAccessingSecurityScopedResource() } }
                let handle = try FileHandle(forReadingFrom: url)
                defer { try? handle.close() }
                let data = try handle.read(upToCount: 65537) ?? Data()
                guard data.count <= 65536 else { throw VpnFailure.profile }
                fileError = ""
                Task { await vpn.importProfile(data) }
            } catch { fileError = "Не удалось прочитать профиль AmneziaWG." }
        }
    }
}
