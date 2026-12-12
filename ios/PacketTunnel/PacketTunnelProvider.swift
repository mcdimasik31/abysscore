import Foundation
import NetworkExtension
import WireGuardKit

final class PacketTunnelProvider: NEPacketTunnelProvider {
    // Raw adapter messages can contain endpoint/configuration details: don't log them.
    private lazy var adapter = WireGuardAdapter(with: self) { _, _ in }
    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        do {
            guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
                  let reference = proto.passwordReference else { throw VpnFailure.profile }
            let profile = try VpnProfile.parse(VpnSecrets.load(reference: reference))
            adapter.start(tunnelConfiguration: profile) { error in
                completionHandler(error == nil ? nil : VpnFailure.permission)
            }
        } catch { completionHandler(VpnFailure.profile) }
    }
    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        adapter.stop { _ in completionHandler() }
    }
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        guard messageData == Data([1]) else { completionHandler?(nil); return }
        adapter.getRuntimeConfiguration { raw in
            guard let raw else { completionHandler?(nil); return }
            // Return only counters/timestamp, never the raw UAPI with private keys.
            completionHandler?(try? JSONEncoder().encode(VpnStatistics(runtime: raw)))
        }
    }
}
