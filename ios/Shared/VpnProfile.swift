import Foundation
import WireGuardKit

enum VpnProfile {
    static func parse(_ raw: String) throws -> TunnelConfiguration {
        guard raw.utf8.count <= 65536 else { throw VpnFailure.profile }
        do {
            let profile = try TunnelConfiguration(fromWgQuickConfig: raw, called: "ABYSSCORE")
            guard profile.peers.count == 1, profile.peers[0].endpoint != nil,
                  !profile.interface.addresses.isEmpty, !profile.interface.dns.isEmpty else { throw VpnFailure.profile }
            return profile
        } catch { throw VpnFailure.profile }
    }
}
struct VpnStatistics: Codable {
    var rx: UInt64 = 0
    var tx: UInt64 = 0
    var handshake: Int64 = 0
    init() { }
    init(runtime: String) {
        for line in runtime.split(separator: "\n") {
            let pair = line.split(separator: "=", maxSplits: 1)
            guard pair.count == 2 else { continue }
            switch pair[0] {
            case "rx_bytes": rx += UInt64(pair[1]) ?? 0
            case "tx_bytes": tx += UInt64(pair[1]) ?? 0
            case "last_handshake_time_sec": handshake = max(handshake, Int64(pair[1]) ?? 0)
            default: break
            }
        }
    }
}
