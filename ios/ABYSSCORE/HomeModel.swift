import Foundation

@MainActor final class HomeModel: ObservableObject {
    @Published var reply: HomeReply?
    @Published var refreshing = false
    @Published var loadingError: String?
    @Published var message: String?
    @Published var reauthenticate = false
    @Published var connectionRequested = false
    @Published var pingMs: Int?
    @Published var pulse = 0
    let username: String
    let accountID:String
    private let token: String
    private var installation: String?
    private var measuring = false
    private(set) var isPreview = false
    var purchaseRequired: Bool { reply.map { !$0.active } ?? false }
    init(session: AuthReply) { token=session.token ?? ""; username=session.user.username;accountID=session.account.id ?? "" }
    #if DEBUG
    convenience init(previewSubscribed: Bool) {
        self.init(session:AuthReply(user:AuthUser(username:"Предпросмотр"),token:nil))
        isPreview=true
        let now=Date()
        reply=HomeReply(serverNow:now,validUntil:now.addingTimeInterval(60),
            server:HomeServer(id:"preview",countryCode:"DE",countryName:"Германия",protocol:"AmneziaWG"),
            subscription:previewSubscribed ? HomeSubscription(id:"preview",plan:"STANDART",lifetime:false,expiresAt:now.addingTimeInterval(30*86400)) : nil,
            device:nil)
    }
    #endif
    func refresh() async {
        guard !isPreview, !refreshing else { return }
        refreshing=true
        defer { refreshing=false }
        do {
            let id=try installation ?? InstallationIdentity.load(); installation=id
            let first=try await AuthApi.access()
            let state:HomeReply
            do {state=try await HomeTransport.snapshot(base:HomeTransport.configuredBase,token:first,installation:id)}
            catch HomeFailure.unauthorized {
                state=try await HomeTransport.snapshot(base:HomeTransport.configuredBase,token:AuthApi.access(force:true,rejected:first),installation:id)
            }
            try Task.checkCancellation()
            reply=try await DeviceAccess.withCurrent(accountID,state); loadingError=nil
        } catch is CancellationError {
        } catch {
            if !Task.isCancelled {
                loadingError=HomeFailure.unavailable.localizedDescription
                if let failure=error as? HomeFailure, case .unauthorized=failure { try? await AuthSession.shared.clear();reauthenticate=true }
                if let failure=error as? AuthError,failure.unauthorized { reauthenticate=true }
            }
        }
    }
    func measurePing() async {
        guard !isPreview, !measuring else { return }
        measuring=true; defer { measuring=false }
        let active=try? await AuthApi.access()
        let value=await HomeTransport.latency(base:HomeTransport.configuredBase,token:active)
        if !Task.isCancelled { pingMs=value }
    }
    func connect(_ vpn: VpnController) async {
        if isPreview { message="Предпросмотр. Подключение VPN недоступно."; return }
        if vpn.running { connectionRequested=false; vpn.disconnect(); return }
        guard let reply else { await refresh(); return }
        guard reply.active else { return }
        guard reply.fresh else { await refresh(); message="Обновите подписку перед подключением."; return }
        guard let device=reply.device else { message="Это устройство ещё не добавлено в подписку."; return }
        guard device.entitled && device.vpnReady else { message=HomeFailure.profile.localizedDescription; return }
        do {
            let id=try installation ?? InstallationIdentity.load(); installation=id
            connectionRequested=true
            await vpn.connectAuthorized(token:token,installationId:id)
            if let error=vpn.errorMessage { connectionRequested=false;message=error }
        } catch { message=HomeFailure.profile.localizedDescription }
    }
    func logout() async -> Bool {
        connectionRequested=false
        guard !isPreview else { return true }
        do { try await AuthApi.logout(token:token); return true }
        catch { message="Не удалось выйти. Попробуйте позже."; return false }
    }
}
