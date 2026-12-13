import Foundation
import Security

private enum SessionStorage {
    private static var query:[String:Any] { [kSecClass as String:kSecClassGenericPassword,
        kSecAttrService as String:"app.abysscore.auth.session",kSecAttrAccount as String:"current"] }
    struct Saved:Codable { let base:String;let session:AuthReply }
    static func load(base:String) throws -> AuthReply? {
        var request=query;request[kSecReturnData as String]=true
        var item:CFTypeRef?
        let status=SecItemCopyMatching(request as CFDictionary,&item)
        if status==errSecItemNotFound {return nil}
        guard status==errSecSuccess,let data=item as? Data,data.count<=8192 else {throw AuthError.unavailable}
        let value=try JSONDecoder().decode(Saved.self,from:data)
        guard value.base==base else {try clear();return nil}
        return value.session
    }
    static func save(_ value:AuthReply,base:String) throws {
        let data=try JSONEncoder().encode(Saved(base:base,session:value))
        let attributes:[String:Any]=[kSecValueData as String:data,
            kSecAttrAccessible as String:kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        let status=SecItemUpdate(query as CFDictionary,attributes as CFDictionary)
        if status==errSecItemNotFound {
            var item=query;attributes.forEach {item[$0.key]=$0.value}
            guard SecItemAdd(item as CFDictionary,nil)==errSecSuccess else {throw AuthError.unavailable}
        } else if status != errSecSuccess {throw AuthError.unavailable}
    }
    static func clear() throws {
        let status=SecItemDelete(query as CFDictionary)
        guard status==errSecSuccess || status==errSecItemNotFound else {throw AuthError.unavailable}
    }
}
actor AuthSession {
    static let shared=AuthSession()
    private var current:AuthReply?
    private var currentBase=""
    private var loaded=false
    private var generation=UUID()
    private var refresh:Task<AuthReply,Error>?
    private var refreshId:UUID?
    private let loader:(String)throws->AuthReply?
    private let persist:(AuthReply,String)throws->Void
    private let erase:()throws->Void
    private let rotate:(AuthReply)async throws->AuthReply
    init(loader:@escaping(String)throws->AuthReply?=SessionStorage.load,
         persist:@escaping(AuthReply,String)throws->Void={try SessionStorage.save($0,base:$1)},
         erase:@escaping()throws->Void=SessionStorage.clear,
         rotate:@escaping(AuthReply)async throws->AuthReply={old in
            let data=try await AuthApi.post("v1/auth/refresh",values:["refreshToken":old.refreshToken],expected:200)
            return try AuthReply.decode(data,previous:old)
         }) {
        self.loader=loader;self.persist=persist;self.erase=erase;self.rotate=rotate
    }
    func restore(base:String)->AuthReply? {
        if currentBase==base && loaded {return current}
        generation=UUID();refresh?.cancel();refresh=nil;refreshId=nil
        currentBase=base;loaded=true
        do {current=try loader(base)}
        catch {current=nil}
        return current
    }
    func establish(_ value:AuthReply,base:String) throws {
        try persist(value,base)
        refresh?.cancel();refresh=nil;refreshId=nil;generation=UUID();current=value;currentBase=base;loaded=true
    }
    func clear() throws {
        // Invalidate in-flight work first: a late refresh must not restore a signed-out account.
        generation=UUID();refresh?.cancel();refresh=nil;refreshId=nil;current=nil;loaded=true
        try erase()
    }
    func access(base:String,force:Bool=false,rejected:String?=nil,expectedAccount:String?=nil) async throws -> String {
        guard let old=restore(base:base),expectedAccount==nil || old.account.id==expectedAccount else {throw AuthError.api(401,"invalid_credentials")}
        if force,let rejected,old.accessToken != rejected {return old.accessToken}
        if !force && old.expiresAt-Date().timeIntervalSince1970>60 {return old.accessToken}
        let version=generation
        let work:Task<AuthReply,Error>
        let flight:UUID
        if let existing=refresh,let id=refreshId {work=existing;flight=id}
        else {
            let rotation=rotate
            let created=Task {try await rotation(old)}
            flight=UUID();refreshId=flight;refresh=created;work=created
        }
        do {
            let value=try await work.value
            guard generation==version,currentBase==base else {throw AuthError.api(401,"invalid_credentials")}
            // All waiters share one rotation; only the first writes the new refresh token.
            if current?.refreshToken==old.refreshToken {
                do {try persist(value,base)}
                catch {try? clear();throw error}
                current=value;refresh=nil;refreshId=nil
            }
            return current?.accessToken ?? value.accessToken
        } catch {
            if generation==version && refreshId==flight {
                refresh=nil;refreshId=nil
                if let failure=error as? AuthError,failure.unauthorized {try? clear()}
            }
            throw error
        }
    }
}
