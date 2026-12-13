import Foundation
import NetworkExtension
import WireGuardKit

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private lazy var adapter = WireGuardAdapter(with: self) { _, _ in }
    private var accessTask: Task<Void,Never>?
    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        accessTask?.cancel()
        accessTask=Task { [weak self] in
            guard let self else { completionHandler(HomeFailure.profile); return }
            var started=false
            do {
                guard let proto=self.protocolConfiguration as? NETunnelProviderProtocol,
                      let reference=proto.passwordReference else { throw HomeFailure.profile }
                let profile=try VpnProfile.parse(VpnSecrets.load(reference:reference))
                let publicKey=profile.interface.privateKey.publicKey.base64Key
                var authorization: HomeAuthorization?
                var access: HomeReply?
                if let authRef=proto.providerConfiguration?["authorizationReference"] as? Data {
                    authorization=try JSONDecoder().decode(HomeAuthorization.self,from:Data(VpnSecrets.load(reference:authRef).utf8))
                    if let auth=authorization {
                        let state=try await HomeTransport.snapshot(base:auth.baseURL,token:auth.token,installation:auth.installationId)
                        guard state.permits(publicKey:publicKey) else { throw HomeFailure.notEntitled }
                        access=state
                    }
                } else {
                    #if !DEBUG
                    throw HomeFailure.notEntitled
                    #endif
                }
                try Task.checkCancellation()
                try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void,Error>) in
                    self.adapter.start(tunnelConfiguration:profile) { error in
                        if let error { continuation.resume(throwing:error) } else { continuation.resume() }
                    }
                }
                started=true; completionHandler(nil)
                guard let auth=authorization else { return } // Debug-only private-server diagnostics.
                while !Task.isCancelled {
                    guard let current=access,current.permits(publicKey:publicKey) else { throw HomeFailure.notEntitled }
                    let delay=min(20,max(0.1,current.validUntil.timeIntervalSince(current.now)))
                    try await Task.sleep(nanoseconds:UInt64(delay*1_000_000_000))
                    guard access?.permits(publicKey:publicKey)==true else { throw HomeFailure.notEntitled }
                    do {
                        let state=try await HomeTransport.snapshot(base:auth.baseURL,token:auth.token,installation:auth.installationId)
                        guard state.permits(publicKey:publicKey) else { throw HomeFailure.notEntitled }
                        access=state
                    } catch is CancellationError { throw CancellationError() }
                    catch HomeFailure.unauthorized { throw HomeFailure.unauthorized }
                    catch HomeFailure.notEntitled { throw HomeFailure.notEntitled }
                    catch {
                        guard access?.permits(publicKey:publicKey)==true else { throw HomeFailure.unavailable }
                    }
                }
            } catch is CancellationError {
                if !started { completionHandler(HomeFailure.unavailable) }
            } catch {
                if started { self.cancelTunnelWithError(HomeFailure.notEntitled) }
                else { completionHandler((error as? HomeFailure) ?? HomeFailure.profile) }
            }
        }
    }
    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        accessTask?.cancel(); accessTask=nil
        adapter.stop { _ in completionHandler() }
    }
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        guard messageData == Data([1]) else { completionHandler?(nil); return }
        adapter.getRuntimeConfiguration { raw in
            guard let raw else { completionHandler?(nil); return }
            completionHandler?(try? JSONEncoder().encode(VpnStatistics(runtime:raw)))
        }
    }
}
