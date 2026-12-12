import Foundation
import Security

enum VpnSecrets {
    private static func query() throws -> [String: Any] {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "ABYSSCORE_KEYCHAIN_GROUP") as? String,
              !group.isEmpty, !group.contains("$(") else { throw VpnFailure.storage }
        return [kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "app.abysscore.vpn.profile",
                kSecAttrAccessGroup as String: group]
    }
    static func save(_ raw: String) throws -> Data {
        var query = try query()
        query[kSecAttrAccount as String] = UUID().uuidString
        var item = query
        item[kSecValueData as String] = Data(raw.utf8)
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw VpnFailure.storage }
        var lookup = query
        lookup[kSecReturnPersistentRef as String] = true
        var reference: CFTypeRef?
        guard SecItemCopyMatching(lookup as CFDictionary, &reference) == errSecSuccess,
              let data = reference as? Data else {
            SecItemDelete(query as CFDictionary)
            throw VpnFailure.storage
        }
        return data
    }
    static func load(reference: Data) throws -> String {
        let query: [String: Any] = [kSecValuePersistentRef as String: reference,
                                   kSecReturnData as String: true]
        var value: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &value) == errSecSuccess,
              let bytes = value as? Data, bytes.count <= 65536,
              let text = String(data: bytes, encoding: .utf8) else { throw VpnFailure.storage }
        return text
    }
    static func remove(reference: Data? = nil) throws {
        let target: [String: Any]
        if let reference { target = [kSecValuePersistentRef as String: reference] }
        else { target = try query() }
        let status = SecItemDelete(target as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw VpnFailure.storage }
    }
}
enum VpnFailure: Error, LocalizedError {
    case storage, profile, permission, device
    var errorDescription: String? {
        switch self {
        case .storage: return "Не удалось открыть защищённый профиль VPN."
        case .profile: return "Нужен корректный личный профиль AmneziaWG одного сервера с адресом и DNS."
        case .permission: return "iOS не разрешила настроить VPN. Проверьте подписанную сборку и разрешение VPN."
        case .device: return "Для проверки VPN нужен настоящий iPhone или iPad."
        }
    }
}
