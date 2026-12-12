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
    static func submit(login: Bool, values: [String: String]) async throws -> AuthReply {
        var request = URLRequest(url: try endpoint(login ? "v1/auth/login" : "v1/auth/register"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: values)
        let (data, response) = try await session.data(for: request)
        guard let response = response as? HTTPURLResponse else { throw AuthError.unavailable }
        guard response.statusCode == (login ? 200 : 201) else {
            let message = try? JSONDecoder().decode(ServerMessage.self, from: data).message
            throw AuthError.message(message ?? "Не удалось выполнить запрос. Попробуйте позже.")
        }
        let result = try JSONDecoder().decode(AuthReply.self, from: data)
        if login {
            guard let token = result.token,
                  token.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil
            else { throw AuthError.unavailable }
        }
        return result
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
