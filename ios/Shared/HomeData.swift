import Foundation
import Security

struct HomeSubscription: Decodable {
    let id: String
    let plan: String
    let lifetime: Bool
    let expiresAt: Date?
}
struct HomeDevice: Decodable {
    let id: String
    let publicKey: String
    let entitled: Bool
    let vpnReady: Bool
}
struct HomeServer: Decodable {
    let id: String
    let countryCode: String
    let countryName: String
    let `protocol`: String
}
struct HomeReply: Decodable {
    let serverNow: Date
    let validUntil: Date
    let server: HomeServer
    let subscription: HomeSubscription?
    let device: HomeDevice?
    var receivedAt = ProcessInfo.processInfo.systemUptime
    private enum CodingKeys: String, CodingKey { case serverNow, validUntil, server, subscription, device }
    var now: Date { serverNow.addingTimeInterval(max(0, ProcessInfo.processInfo.systemUptime - receivedAt)) }
    var active: Bool { subscription.map { $0.lifetime || ($0.expiresAt ?? .distantPast) > now } ?? false }
    var fresh: Bool { now < validUntil }
    func permits(publicKey: String) -> Bool {
        active && fresh && device?.entitled == true && device?.vpnReady == true && device?.publicKey == publicKey
    }
    var remaining: String {
        guard let subscription else { return "—" }
        if subscription.lifetime { return "Бессрочно" }
        let days = Int(ceil(max(0,(subscription.expiresAt ?? .distantPast).timeIntervalSince(now))/86400))
        let suffix: String
        if (11...14).contains(days % 100) { suffix = "дней" }
        else { switch days % 10 { case 1: suffix = "день"; case 2...4: suffix = "дня"; default: suffix = "дней" } }
        return "\(days) \(suffix)"
    }
}
struct HomeAuthorization: Codable { let baseURL: String; let token: String; let installationId: String }

enum HomeFailure: Error, LocalizedError {
    case unavailable, unauthorized, notEntitled, profile
    var errorDescription: String? {
        switch self {
        case .unavailable: return "Не удалось обновить подписку. Попробуйте позже."
        case .unauthorized: return "Войдите в аккаунт повторно."
        case .notEntitled: return "Подписка или доступ устройства изменились."
        case .profile: return "VPN-профиль этого устройства ещё не готов."
        }
    }
}
private final class HomeNoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
}
enum HomeTransport {
    static var configuredBase: String { Bundle.main.object(forInfoDictionaryKey: "ABYSSCORE_API_URL") as? String ?? "" }
    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 5; config.timeoutIntervalForResource = 10
        config.httpShouldSetCookies = false; config.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: config, delegate: HomeNoRedirect(), delegateQueue: nil)
    }()
    private static func endpoint(_ base: String, _ path: String) throws -> URL {
        guard let url = URL(string: base), url.scheme == "https", url.host != nil,
              url.user == nil, url.password == nil, url.query == nil, url.fragment == nil else { throw HomeFailure.unavailable }
        return url.appendingPathComponent(path)
    }
    static func snapshot(base:String,token:String,installation:String) async throws -> HomeReply {
        let start=ProcessInfo.processInfo.systemUptime
        var request=URLRequest(url:try endpoint(base,"v1/subscription"))
        request.setValue("Bearer \(token)",forHTTPHeaderField:"Authorization")
        let (data,response)=try await session.data(for:request)
        guard let response=response as? HTTPURLResponse else {throw HomeFailure.unavailable}
        if response.statusCode==401 {throw HomeFailure.unauthorized}
        guard response.statusCode==200,data.count<=16384,let stamp=response.value(forHTTPHeaderField:"Date") else {throw HomeFailure.unavailable}
        let clock=DateFormatter();clock.locale=Locale(identifier:"en_US_POSIX");clock.timeZone=TimeZone(secondsFromGMT:0)
        clock.dateFormat="EEE, dd MMM yyyy HH:mm:ss z"
        guard let now=clock.date(from:stamp) else {throw HomeFailure.unavailable}
        struct Wire:Decodable {let planCode:String;let expiresAt:String?;let effectiveLimit:Int}
        let value=try JSONDecoder().decode(Wire.self,from:data)
        let formatter=ISO8601DateFormatter();formatter.formatOptions=[.withInternetDateTime,.withFractionalSeconds]
        let expiry:Date?
        if let raw=value.expiresAt {
            guard let date=formatter.date(from:raw) else {throw HomeFailure.unavailable}
            expiry=date
        } else {expiry=nil}
        let paid=["standard","medium","family"].contains(value.planCode) && value.effectiveLimit>0
        let plan=value.planCode=="standard" ? "STANDART":value.planCode.uppercased()
        let sub=paid ? HomeSubscription(id:installation,plan:plan,lifetime:expiry==nil,expiresAt:expiry):nil
        // Account payment alone does not authorize an imported VPN profile.
        var reply=HomeReply(serverNow:now,validUntil:now.addingTimeInterval(60),
            server:HomeServer(id:"fornex-de",countryCode:"DE",countryName:"Германия",protocol:"AmneziaWG"),
            subscription:sub,device:nil)
        reply.receivedAt=start
        return reply
    }
    /// Median HTTPS request/response RTT to this VPS, not ICMP or a bandwidth measurement.
    static func latency(base: String,token:String?=nil) async -> Int? {
        guard let token else {return nil}
        do {
            var samples = [Int]()
            for _ in 0..<3 {
                var request = URLRequest(url: try endpoint(base,"v1/me"),cachePolicy:.reloadIgnoringLocalCacheData,timeoutInterval:5)
                request.setValue("Bearer \(token)",forHTTPHeaderField:"Authorization")
                let start = ProcessInfo.processInfo.systemUptime
                let (data,response) = try await session.data(for:request)
                guard let response = response as? HTTPURLResponse, response.statusCode == 200, data.count <= 4096,
                      let object = try JSONSerialization.jsonObject(with:data) as? [String:Any], object["account"] is [String:Any] else { return nil }
                samples.append(max(1,Int((ProcessInfo.processInfo.systemUptime-start)*1000)))
            }
            return samples.sorted()[1]
        } catch { return nil }
    }
}

enum InstallationIdentity {
    static func load() throws -> String {
        let query: [String:Any] = [kSecClass as String:kSecClassGenericPassword,
            kSecAttrService as String:"app.abysscore.installation",kSecAttrAccount as String:"id"]
        var lookup = query; lookup[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary,&result)
        if status == errSecSuccess, let bytes = result as? Data, let value = String(data:bytes,encoding:.utf8), UUID(uuidString:value) != nil { return value }
        guard status == errSecItemNotFound else { throw HomeFailure.profile }
        let value = UUID().uuidString.lowercased()
        var item = query; item[kSecValueData as String] = Data(value.utf8)
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard SecItemAdd(item as CFDictionary,nil) == errSecSuccess else { throw HomeFailure.profile }
        return value
    }
}
