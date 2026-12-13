import Foundation

struct AuthUser: Decodable { let username: String }
struct AuthReply: Decodable { let user: AuthUser; let token: String? }
private struct ServerMessage: Decodable { let message: String }

enum AuthError: LocalizedError {
    case unavailable
    case message(String)
    var errorDescription: String? {
        switch self {
        case .unavailable: return "Сервис временно недоступен. Попробуйте позже."
        case .message(let value): return value
        }
    }
}
private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
struct RegistrationChallenge {
    let verificationId:String
    let deadline:TimeInterval
    static func decode(_ data:Data,started:TimeInterval) throws -> RegistrationChallenge {
        struct Wire:Decodable {let verificationId:String;let expiresAt:String;let serverNow:String}
        let value=try JSONDecoder().decode(Wire.self,from:data)
        let formatter=ISO8601DateFormatter();formatter.formatOptions=[.withInternetDateTime,.withFractionalSeconds]
        guard value.verificationId.range(of:"^[A-Za-z0-9_-]{43}$",options:.regularExpression) != nil,
              let expiry=formatter.date(from:value.expiresAt),let now=formatter.date(from:value.serverNow)
        else {throw AuthError.unavailable}
        return RegistrationChallenge(verificationId:value.verificationId,deadline:started+max(0,min(900,expiry.timeIntervalSince(now))))
    }
}
enum AuthApi {
    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 20
        config.httpShouldSetCookies = false
        return URLSession(configuration: config, delegate: NoRedirectDelegate(), delegateQueue: nil)
    }()
    private static func endpoint(_ path: String) throws -> URL {
        let base = Bundle.main.object(forInfoDictionaryKey: "ABYSSCORE_API_URL") as? String ?? ""
        guard let url = URL(string: base), url.scheme == "https", url.host != nil,
              url.user == nil, url.password == nil, url.query == nil, url.fragment == nil else {
            throw AuthError.unavailable
        }
        return url.appendingPathComponent(path)
    }
    private static func post(_ path:String,values:[String:String],expected:Int) async throws -> Data {
        var request=URLRequest(url:try endpoint(path))
        request.httpMethod="POST";request.setValue("application/json",forHTTPHeaderField:"Content-Type")
        request.httpBody=try JSONSerialization.data(withJSONObject:values)
        let (data,response)=try await session.data(for:request)
        guard data.count<=16384,let response=response as? HTTPURLResponse else {throw AuthError.unavailable}
        guard response.statusCode==expected else {
            let message=try? JSONDecoder().decode(ServerMessage.self,from:data).message
            throw AuthError.message(message ?? "Не удалось выполнить запрос. Попробуйте позже.")
        }
        return data
    }
    private static func authenticated(_ data:Data) throws -> AuthReply {
        let reply=try JSONDecoder().decode(AuthReply.self,from:data)
        guard let token=reply.token,token.range(of:"^[A-Za-z0-9_-]{43}$",options:.regularExpression) != nil else {throw AuthError.unavailable}
        return reply
    }
    static func submit(login:Bool,values:[String:String]) async throws -> AuthReply {
        guard login else {throw AuthError.unavailable}
        return try authenticated(await post("v1/auth/login",values:values,expected:200))
    }
    static func register(values:[String:String]) async throws -> RegistrationChallenge {
        let started=ProcessInfo.processInfo.systemUptime
        let data=try await post("v1/auth/register",values:values,expected:202)
        return try RegistrationChallenge.decode(data,started:started)
    }
    static func resend(_ id:String) async throws -> RegistrationChallenge {
        let started=ProcessInfo.processInfo.systemUptime
        let data=try await post("v1/auth/resend-email",values:["verificationId":id],expected:202)
        return try RegistrationChallenge.decode(data,started:started)
    }
    static func verify(_ id:String,code:String) async throws -> AuthReply {
        return try authenticated(await post("v1/auth/verify-email",values:["verificationId":id,"code":code],expected:200))
    }
    static func cancel(_ id:String) async throws {
        _=try await post("v1/auth/cancel-registration",values:["verificationId":id],expected:204)
    }
    static func logout(token: String) async throws {
        var request = URLRequest(url: try endpoint("v1/auth/logout"))
        request.httpMethod = "POST"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        let (_, response) = try await session.data(for: request)
        guard let code = (response as? HTTPURLResponse)?.statusCode, code == 204 || code == 401 else {
            throw AuthError.message("Не удалось выйти. Попробуйте позже.")
        }
    }
}
