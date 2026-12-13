import Foundation
import NetworkExtension

@MainActor final class VpnController: ObservableObject {
    @Published var status = "Отключено"
    @Published var running = false
    @Published var busy = true
    @Published var errorMessage: String?
    @Published var hasProfile = false
    @Published var stats = VpnStatistics()
    private var manager: NETunnelProviderManager?
    private var timer: Timer?
    private var observer: NSObjectProtocol?
    private var startedAt: Int64 = 0
    private let providerID = "app.abysscore.vpn.PacketTunnel"

    init() {
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
        Task { await load() }
    }
    deinit {
        timer?.invalidate()
        if let observer { NotificationCenter.default.removeObserver(observer) }
    }
    private func load() async {
        defer { busy = false }
        do {
            let saved = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = saved.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerID }
            hasProfile = (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.passwordReference != nil
            refresh()
            timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
                Task { @MainActor in self?.refresh(); self?.poll() }
            }
        } catch { errorMessage = VpnFailure.permission.localizedDescription }
    }
    func importProfile(_ data: Data) async {
        guard !busy && !running else { return }
        busy = true; errorMessage = nil
        var newReference: Data?
        var preferencesSaved = false
        let configured = manager ?? NETunnelProviderManager()
        let oldProtocol = manager?.protocolConfiguration
        let oldReference = (oldProtocol as? NETunnelProviderProtocol)?.passwordReference
        let oldAuthorization = (oldProtocol as? NETunnelProviderProtocol)?.providerConfiguration?["authorizationReference"] as? Data
        defer { busy = false }
        do {
            guard data.count <= 65536, let raw = String(data: data, encoding: .utf8) else { throw VpnFailure.profile }
            let profile = try VpnProfile.parse(raw)
            let reference = try VpnSecrets.save(raw)
            newReference = reference
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = providerID
            proto.serverAddress = profile.peers[0].endpoint?.stringRepresentation ?? "ABYSSCORE"
            proto.passwordReference = reference
            configured.protocolConfiguration = proto
            configured.localizedDescription = "ABYSSCORE"
            configured.isEnabled = true
            try await configured.saveToPreferences()
            preferencesSaved = true
            manager = configured; hasProfile = true; status = "Личный профиль сохранён"
            if let oldReference { try? VpnSecrets.remove(reference: oldReference) }
            if let oldAuthorization { try? VpnSecrets.remove(reference: oldAuthorization) }
            // Once preferences are committed, retain their Keychain reference even if reload fails.
            try await configured.loadFromPreferences()
        } catch {
            if !preferencesSaved {
                if let newReference { try? VpnSecrets.remove(reference: newReference) }
                manager?.protocolConfiguration = oldProtocol
            }
            errorMessage = (error as? VpnFailure)?.localizedDescription ?? VpnFailure.permission.localizedDescription
        }
    }
    func connectAuthorized(token: String, installationId: String) async {
        #if targetEnvironment(simulator)
        errorMessage = VpnFailure.device.localizedDescription
        #else
        guard !busy, !running, let manager,
              let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
              let reference = proto.passwordReference else {
            errorMessage = HomeFailure.profile.localizedDescription; return
        }
        busy = true; errorMessage = nil
        var newReference: Data?
        var saved = false
        let old = manager.protocolConfiguration
        let oldAuthorization = proto.providerConfiguration?["authorizationReference"] as? Data
        defer { busy = false }
        do {
            let profile = try VpnProfile.parse(VpnSecrets.load(reference: reference))
            let confirmation = try await HomeTransport.snapshot(base: HomeTransport.configuredBase, token: token, installation: installationId)
            guard confirmation.permits(publicKey: profile.interface.privateKey.publicKey.base64Key) else { throw HomeFailure.notEntitled }
            let authorization = HomeAuthorization(baseURL: HomeTransport.configuredBase, token: token, installationId: installationId)
            let raw = String(decoding: try JSONEncoder().encode(authorization), as: UTF8.self)
            let authReference = try VpnSecrets.save(raw); newReference = authReference
            guard let configured = proto.copy() as? NETunnelProviderProtocol else { throw HomeFailure.profile }
            configured.providerConfiguration = ["authorizationReference": authReference]
            manager.protocolConfiguration = configured
            try await manager.saveToPreferences(); saved = true
            if let oldAuthorization { try? VpnSecrets.remove(reference: oldAuthorization) }
            try await manager.loadFromPreferences()
            busy = false
            connect()
        } catch {
            if !saved {
                if let newReference { try? VpnSecrets.remove(reference: newReference) }
                manager.protocolConfiguration = old
            }
            errorMessage = (error as? LocalizedError)?.errorDescription ?? HomeFailure.unavailable.localizedDescription
        }
        #endif
    }
    func connect() {
        #if targetEnvironment(simulator)
        errorMessage = VpnFailure.device.localizedDescription
        return
        #else
        guard let manager, !running, !busy else { return }
        do {
            errorMessage = nil
            startedAt = Int64(Date().timeIntervalSince1970)
            stats = VpnStatistics()
            try manager.connection.startVPNTunnel()
            running = true; status = "Подключение…"
        } catch { errorMessage = VpnFailure.permission.localizedDescription }
        #endif
    }
    func disconnect() { manager?.connection.stopVPNTunnel(); status = "Отключение…" }
    func deleteProfile() async {
        guard !busy && !running else { return }
        busy = true
        defer { busy = false }
        do {
            try await manager?.removeFromPreferences()
            try VpnSecrets.remove()
            manager = nil; hasProfile = false; stats = VpnStatistics(); status = "Отключено"
        } catch { errorMessage = VpnFailure.storage.localizedDescription }
    }
    private func refresh() {
        let state = manager?.connection.status ?? .disconnected
        running = [.connected, .connecting, .reasserting, .disconnecting].contains(state)
        switch state {
        case .connecting, .reasserting: status = "Подключение…"
        case .connected:
            let now = Int64(Date().timeIntervalSince1970)
            status = stats.handshake > 0 && stats.handshake >= startedAt - 1 && now - stats.handshake <= 180
                ? "Handshake подтверждён" : "Туннель запущен. Ожидается handshake"
        case .disconnecting: status = "Отключение…"
        default: status = "Отключено"
        }
    }
    private func poll() {
        guard manager?.connection.status == .connected,
              let session = manager?.connection as? NETunnelProviderSession else { return }
        try? session.sendProviderMessage(Data([1])) { [weak self] data in
            guard let data, let stats = try? JSONDecoder().decode(VpnStatistics.self, from: data) else { return }
            Task { @MainActor in self?.stats = stats; self?.refresh() }
        }
    }
}
