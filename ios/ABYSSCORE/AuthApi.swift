import Foundation

struct AuthUser: Codable { let username:String; var id:String?=nil }
struct AuthReply: Codable, CustomStringConvertible {
    let account:AuthUser
    let accessToken:String
    let refreshToken:String
    let sessionId:String
    let expiresAt:TimeInterval
    var user:AuthUser { account }
    var token:String? { accessToken.isEmpty ? nil:accessToken }
    var description:String { "AuthReply(redacted)" }
    init(user:AuthUser,token:String?) {
        account=user;accessToken=token ?? "";refreshToken="";sessionId="";expiresAt=0
    }
    private init(account:AuthUser,access:String,refresh:String,session:String,expiry:TimeInterval) {
        self.account=account;accessToken=access;refreshToken=refresh;sessionId=session;expiresAt=expiry
    }
    static func decode(_ data:Data,previous:AuthReply?=nil) throws -> AuthReply {
        struct Wire:Decodable {
            let account:AuthUser?
            let accessToken:String
            let refreshToken:String
            let sessionId:String
            let tokenType:String
            let expiresIn:Int
        }
        let value=try JSONDecoder().decode(Wire.self,from:data)
        guard let account=value.account ?? previous?.account, !account.username.isEmpty,
              let id=account.id,UUID(uuidString:id) != nil,UUID(uuidString:value.sessionId) != nil,
              value.tokenType=="Bearer",(1...900).contains(value.expiresIn),
              value.accessToken.range(of:"^[A-Za-z0-9_-]{43}$",options:.regularExpression) != nil,
              value.refreshToken.range(of:"^[A-Za-z0-9_-]{43}$",options:.regularExpression) != nil,
              previous == nil || value.sessionId==previous?.sessionId else { throw AuthError.unavailable }
        return AuthReply(account:account,access:value.accessToken,refresh:value.refreshToken,
                         session:value.sessionId,expiry:Date().timeIntervalSince1970+Double(value.expiresIn))
    }
}
enum AuthError:LocalizedError {
    case unavailable,message(String),api(Int,String)
    var code:String? { if case .api(_,let value)=self { return value };return nil }
    var unauthorized:Bool { if case .api(401,_)=self { return true };return false }
    var errorDescription:String? {
        switch self {
        case .unavailable:return "Сервис временно недоступен. Попробуйте позже."
        case .message(let value):return value
        case .api(_,let value):
            switch value {
            case "invalid_credentials":return "Неверный логин или пароль. Либо войдите в аккаунт повторно."
            case "otp_required":return "Введите код из приложения-аутентификатора."
            case "invalid_otp":return "Неверный код аутентификатора. Попробуйте новый код."
            case "rate_limited":return "Слишком много попыток. Подождите и повторите."
            case "verification_expired":return "Код истёк. Повторите регистрацию."
            case "invalid_code":return "Неверный код подтверждения."
            case "verification_locked":return "Попытки исчерпаны. Повторите регистрацию."
            case "resend_cooldown":return "Подождите перед повторной отправкой кода."
            case "registration_unavailable":return "Этот логин или email недоступен."
            case "session_limit":return "Достигнут лимит входов. Завершите лишние сеансы."
            default:return "Не удалось выполнить запрос. Попробуйте позже."
            }
        }
    }
}
private final class NoRedirectDelegate:NSObject,URLSessionTaskDelegate {
    func urlSession(_ session:URLSession,task:URLSessionTask,willPerformHTTPRedirection response:HTTPURLResponse,
                    newRequest request:URLRequest,completionHandler:@escaping(URLRequest?)->Void) { completionHandler(nil) }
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
    static var base:String { Bundle.main.object(forInfoDictionaryKey:"ABYSSCORE_API_URL") as? String ?? "" }
    private static let session:URLSession = {
        let config=URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest=15;config.timeoutIntervalForResource=20
        config.httpShouldSetCookies=false
        return URLSession(configuration:config,delegate:NoRedirectDelegate(),delegateQueue:nil)
    }()
    private static func endpoint(_ path:String) throws -> URL {
        guard let url=URL(string:base),url.scheme=="https",url.host != nil,
              url.user==nil,url.password==nil,url.query==nil,url.fragment==nil else { throw AuthError.unavailable }
        return url.appendingPathComponent(path)
    }
    static func post(_ path:String,values:[String:String],expected:Int,token:String?=nil) async throws -> Data {
        var request=URLRequest(url:try endpoint(path))
        request.httpMethod="POST";request.setValue("application/json",forHTTPHeaderField:"Content-Type")
        request.httpBody=try JSONSerialization.data(withJSONObject:values)
        if let token { request.setValue("Bearer \(token)",forHTTPHeaderField:"Authorization") }
        let (data,response)=try await session.data(for:request)
        guard data.count<=16384,let response=response as? HTTPURLResponse else {throw AuthError.unavailable}
        guard response.statusCode==expected else {
            struct WireError:Decodable {let error:String}
            let code=(try? JSONDecoder().decode(WireError.self,from:data))?.error ?? "unavailable"
            throw AuthError.api(response.statusCode,code)
        }
        return data
    }
    private static func authenticated(_ data:Data) async throws -> AuthReply {
        let reply=try AuthReply.decode(data)
        try await AuthSession.shared.establish(reply,base:base)
        return reply
    }
    static func submit(login:Bool,values:[String:String]) async throws -> AuthReply {
        guard login else {throw AuthError.unavailable}
        var payload=values
        let identifier=payload.removeValue(forKey:"identifier") ?? payload.removeValue(forKey:"username") ?? ""
        payload[identifier.contains("@") ? "identifier":"username"]=identifier
        payload["deviceName"]="iOS"
        return try await authenticated(post("v1/auth/login",values:payload,expected:200))
    }
    static func register(values:[String:String]) async throws -> RegistrationChallenge {
        let started=ProcessInfo.processInfo.systemUptime
        let data=try await post("v1/auth/register",values:values.merging(["deviceName":"iOS"]){_,new in new},expected:202)
        return try RegistrationChallenge.decode(data,started:started)
    }
    static func resend(_ id:String) async throws -> RegistrationChallenge {
        let started=ProcessInfo.processInfo.systemUptime
        let data=try await post("v1/auth/resend-email",values:["verificationId":id],expected:202)
        return try RegistrationChallenge.decode(data,started:started)
    }
    static func verify(_ id:String,code:String) async throws -> AuthReply {
        return try await authenticated(post("v1/auth/verify-email",values:["verificationId":id,"code":code],expected:200))
    }
    static func cancel(_ id:String) async throws { _=try await post("v1/auth/cancel-registration",values:["verificationId":id],expected:204) }
    static func restored() async -> AuthReply? { await AuthSession.shared.restore(base:base) }
    static func access(force:Bool=false,rejected:String?=nil,expectedAccount:String?=nil) async throws -> String { try await AuthSession.shared.access(base:base,force:force,rejected:rejected,expectedAccount:expectedAccount) }
    static func logout(token:String) async throws {
        do {
            let active=try await access()
            do { _=try await post("v1/auth/logout",values:[:],expected:204,token:active) }
            catch let error as AuthError where error.unauthorized {
                _=try await post("v1/auth/logout",values:[:],expected:204,token:access(force:true,rejected:active))
            }
        } catch let error as AuthError where error.unauthorized { }
        try await AuthSession.shared.clear()
    }
}
