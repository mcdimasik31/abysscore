import Foundation
import Security
import WireGuardKit

private enum ManagedVpnIdentity {
    static func load(account:String,device:String,create:Bool)throws->PrivateKey?{
        guard UUID(uuidString:account) != nil,UUID(uuidString:device) != nil else{throw AuthError.unavailable}
        let query:[String:Any]=[kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:"app.abysscore.managed.vpn.identity",
            kSecAttrAccount as String:AuthApi.base+"|"+account+"|"+device]
        var lookup=query;lookup[kSecReturnData as String]=true
        var item:CFTypeRef?
        let status=SecItemCopyMatching(lookup as CFDictionary,&item)
        if status==errSecSuccess{
            guard let data=item as? Data,let key=PrivateKey(rawValue:data) else{throw AuthError.unavailable}
            return key
        }
        guard status==errSecItemNotFound else{throw AuthError.unavailable}
        guard create else{return nil}
        let key=PrivateKey()
        var insert=query;insert[kSecValueData as String]=key.rawValue;insert[kSecAttrAccessible as String]=kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let result=SecItemAdd(insert as CFDictionary,nil)
        if result==errSecDuplicateItem{return try load(account:account,device:device,create:false)}
        guard result==errSecSuccess else{throw AuthError.unavailable}
        return key
    }
}
enum ManagedVpnProfile {
    private struct RequestRow:Decodable{let id:String;let serverId:String;let publicKey:String;let status:String}
    private struct Requests:Decodable{let requests:[RequestRow]}
    private struct Server:Decodable{let id:String;let `protocol`:String;let smartReady:Bool}
    private struct Servers:Decodable{let servers:[Server]}
    private struct Parameters:Decodable{
        let requestId:String;let serverId:String;let clientPublicKey:String;let serverPublicKey:String
        let `protocol`:String;let address:String;let endpoint:String;let dns:String
    }
    private struct Permission:Decodable{let requestId:String;let remainingSeconds:Int}
    private static func ipv4(_ value:String)->Bool{
        let parts=value.split(separator:".",omittingEmptySubsequences:false)
        return parts.count==4 && parts.allSatisfy{part in
            !part.isEmpty && part.count<=3 && part.utf8.allSatisfy{(48...57).contains($0)} && UInt8(part) != nil
        }
    }
    static func inspect(_ account:String,create:Bool)async throws->String{
        guard let local=try await DeviceAccess.current(account) else{return "Сначала активируйте это устройство."}
        let rows=try JSONDecoder().decode(Requests.self,from:await DeviceAccess.device(account,"v1/vpn/requests")).requests
        guard rows.count<=1 else{return "Обнаружено несколько заявок. Требуется проверка администратора."}
        let prior=rows.first
        guard let key=try ManagedVpnIdentity.load(account:account,device:local.deviceId,create:create && prior==nil) else{
            return prior==nil ? "VPN-профиль ещё не запрошен.":"Локальный ключ существующего профиля отсутствует. Требуется безопасный перевыпуск."
        }
        let publicKey=key.publicKey.base64Key
        if let prior{
            guard prior.publicKey==publicKey else{return "Ключ существующего профиля не совпадает. Требуется перевыпуск."}
            if prior.status=="revoked"{return "Профиль отозван. Требуется безопасный перевыпуск."}
            guard prior.status=="provisioned" else{return "Заявка ожидает подтверждения VPN-сервером."}
            guard UUID(uuidString:prior.id) != nil else{throw AuthError.unavailable}
            let path="v1/vpn/requests/"+prior.id
            let parameters:Parameters
            do{parameters=try JSONDecoder().decode(Parameters.self,from:await DeviceAccess.device(account,path+"/connection"))}
            catch AuthError.api(409,_){return "Сервер пока не подтвердил параметры профиля."}
            let endpoint=parameters.endpoint.split(separator:":",omittingEmptySubsequences:false)
            guard parameters.requestId==prior.id,parameters.serverId==prior.serverId,parameters.clientPublicKey==publicKey,parameters.protocol=="WireGuard",
                  parameters.address.hasSuffix("/32"),ipv4(String(parameters.address.dropLast(3))),ipv4(parameters.dns),
                  endpoint.count==2,ipv4(String(endpoint[0])),let port=UInt16(endpoint[1]),port>0,PublicKey(base64Key:parameters.serverPublicKey) != nil else{throw AuthError.unavailable}
            let permission=try JSONDecoder().decode(Permission.self,from:await DeviceAccess.device(account,path+"/authorization"))
            guard permission.requestId==prior.id,(1...120).contains(permission.remainingSeconds) else{throw AuthError.unavailable}
            return "Параметры WireGuard подтверждены. Подключение AmneziaWG ещё не настроено."
        }
        guard create else{return "VPN-профиль ещё не запрошен."}
        let servers=try JSONDecoder().decode(Servers.self,from:await DeviceAccess.device(account,"v1/vpn/servers")).servers
        guard let server=servers.first(where:{$0.smartReady && $0.protocol=="WireGuard"}),UUID(uuidString:server.id) != nil else{return "Нет доступного управляемого VPN-сервера."}
        _=try await DeviceAccess.device(account,"v1/vpn/requests",method:"POST",body:["serverId":server.id,"publicKey":publicKey,"deviceName":"iOS"])
        return "Заявка отправлена. Обновите статус после подтверждения сервером."
    }
}
