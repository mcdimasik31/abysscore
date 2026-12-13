import Foundation
import Security

private final class DeviceNoRedirect:NSObject,URLSessionTaskDelegate {
    func urlSession(_ session:URLSession,task:URLSessionTask,willPerformHTTPRedirection response:HTTPURLResponse,newRequest request:URLRequest,completionHandler:@escaping(URLRequest?)->Void){completionHandler(nil)}
}
struct AccessDeviceRow:Decodable,Identifiable {
    let id:String;let name:String
    var recipientUsername:String?=nil
    var entitled:Bool?=nil
}
struct AccessInfo:Decodable {
    let deviceLimit:Int;let hasKey:Bool;let keyVersion:Int?
    let devices:[AccessDeviceRow];let receivedDevices:[AccessDeviceRow]
}
struct InvitationRow:Decodable,Identifiable {
    let id:String;let expiresAt:String;let status:String
    var title:String { switch status {case "pending":return "Ожидает активации";case "consumed":return "Использовано";case "revoked":return "Отозвано";default:return "Истекло"} }
}
struct InvitationList:Decodable {let invitations:[InvitationRow]}
struct LocalDevice:Decodable {
    let deviceId:String;let recipientAccountId:String?;let planCode:String;let expiresAt:String?;let lifetime:Bool
}
enum DeviceTokenStore {
    private static func query(_ account:String)->[String:Any] {
        [kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:"app.abysscore.device.token",
         kSecAttrAccount as String:AuthApi.base+"|"+account]
    }
    static func load(_ account:String)throws->String? {
        guard UUID(uuidString:account) != nil else {throw AuthError.unavailable}
        var lookup=query(account);lookup[kSecReturnData as String]=true
        var item:CFTypeRef?;let status=SecItemCopyMatching(lookup as CFDictionary,&item)
        if status==errSecItemNotFound{return nil}
        guard status==errSecSuccess,let data=item as? Data,let token=String(data:data,encoding:.utf8),token.count==43,
              token.range(of:"^[A-Za-z0-9_-]{43}$",options:.regularExpression) != nil else {throw AuthError.unavailable}
        return token
    }
    static func token(_ account:String)throws->String {
        if let prior=try load(account){return prior}
        var bytes=[UInt8](repeating:0,count:32)
        guard SecRandomCopyBytes(kSecRandomDefault,bytes.count,&bytes)==errSecSuccess else {throw AuthError.unavailable}
        let token=Data(bytes).base64EncodedString().replacingOccurrences(of:"+",with:"-").replacingOccurrences(of:"/",with:"_").replacingOccurrences(of:"=",with:"")
        var item=query(account);item[kSecValueData as String]=Data(token.utf8);item[kSecAttrAccessible as String]=kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status=SecItemAdd(item as CFDictionary,nil)
        if status==errSecDuplicateItem,let prior=try load(account){return prior}
        guard status==errSecSuccess else {throw AuthError.unavailable}
        return token
    }
}
enum DeviceAccess {
    private static let session:URLSession = {
        let c=URLSessionConfiguration.ephemeral;c.timeoutIntervalForRequest=15;c.timeoutIntervalForResource=20;c.httpShouldSetCookies=false;c.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration:c,delegate:DeviceNoRedirect(),delegateQueue:nil)
    }()
    static func message(_ error:Error)->String {
        switch (error as? AuthError)?.code {
        case "device_limit":return "Свободных мест нет."
        case "invitation_unavailable":return "Приглашение истекло, отозвано или уже использовано."
        case "invalid_access_key":return "Ключ недействителен или принадлежит другому аккаунту."
        case "device_conflict":return "Устройство уже привязано. Проверьте список."
        case "subscription_required":return "Необходима действующая подписка."
        case "invalid_current_password":return "Неверный текущий пароль."
        default:return (error as? AuthError)?.localizedDescription ?? "Не удалось выполнить запрос. Обновите список перед повтором."
        }
    }
    private static func request(_ path:String,method:String,authorization:String,body:[String:String]?=nil)async throws->Data {
        guard let base=URL(string:AuthApi.base),base.scheme=="https",base.host != nil,base.user==nil,base.password==nil,base.query==nil,base.fragment==nil else {throw AuthError.unavailable}
        var request=URLRequest(url:base.appendingPathComponent(path));request.httpMethod=method
        request.setValue(authorization,forHTTPHeaderField:"Authorization");request.setValue("no-store",forHTTPHeaderField:"Cache-Control")
        if let body {request.setValue("application/json",forHTTPHeaderField:"Content-Type");request.httpBody=try JSONSerialization.data(withJSONObject:body)}
        let (data,response)=try await session.data(for:request)
        guard data.count<=65536,let response=response as? HTTPURLResponse else {throw AuthError.unavailable}
        guard (200...299).contains(response.statusCode) else {
            struct WireError:Decodable{let error:String}
            throw AuthError.api(response.statusCode,(try? JSONDecoder().decode(WireError.self,from:data))?.error ?? "unavailable")
        }
        return data
    }
    static func account(_ account:String,_ path:String,method:String="GET",body:[String:String]?=nil)async throws->Data {
        let token=try await AuthApi.access(expectedAccount:account)
        return try await request(path,method:method,authorization:"Bearer "+token,body:body)
    }
    static func device(_ account:String,_ path:String,method:String="GET",body:[String:String]?=nil)async throws->Data {
        _=try await AuthApi.access(expectedAccount:account)
        guard let secret=try DeviceTokenStore.load(account) else{throw AuthError.api(401,"device_revoked")}
        return try await request(path,method:method,authorization:"Device "+secret,body:body)
    }
    static func current(_ account:String)async throws->LocalDevice? {
        guard let secret=try DeviceTokenStore.load(account) else{return nil}
        do {
            let data=try await request("v1/access/device",method:"GET",authorization:"Device "+secret)
            let device=try JSONDecoder().decode(LocalDevice.self,from:data)
            guard device.recipientAccountId==account else{throw AuthError.unavailable}
            return device
        } catch let error as AuthError where error.unauthorized {return nil}
    }
    static func activate(_ accountID:String,key:String,invite:Bool,name:String)async throws {
        guard key.count==24,key.range(of:"^[A-Z0-9]{24}$",options:.regularExpression) != nil,!name.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty else{throw AuthError.message("Введите 24 заглавные латинские буквы и цифры и название устройства.")}
        if try await current(accountID) != nil {throw AuthError.api(409,"device_conflict")}
        let secret=try DeviceTokenStore.token(accountID)
        _=try await account(accountID,invite ? "v1/access/invitations/redeem":"v1/access/activate",method:"POST",body:[(invite ? "key":"accessKey"):key,"deviceToken":secret,"name":String(name.prefix(80))])
    }
    static func withCurrent(_ accountID:String,_ snapshot:HomeReply)async throws->HomeReply {
        guard let value=try await current(accountID) else{return snapshot}
        let formatter=ISO8601DateFormatter();formatter.formatOptions=[.withInternetDateTime,.withFractionalSeconds]
        let expiry:Date?
        if let raw=value.expiresAt{guard let parsed=formatter.date(from:raw) else {throw AuthError.unavailable};expiry=parsed}else{expiry=nil}
        let sub=HomeSubscription(id:value.deviceId,plan:value.planCode=="standard" ? "STANDART":value.planCode.uppercased(),lifetime:value.lifetime,expiresAt:expiry)
        var reply=HomeReply(serverNow:snapshot.serverNow,validUntil:snapshot.validUntil,server:snapshot.server,subscription:sub,
            device:HomeDevice(id:value.deviceId,publicKey:"",entitled:true,vpnReady:false))
        reply.receivedAt=snapshot.receivedAt;return reply
    }
}
