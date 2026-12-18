import Foundation
import Security

/// Abstraction over secret profile URL persistence allowing in-memory doubles in tests.
public protocol SecretStore: Sendable {
    func saveURL(_ url: String, for id: UUID) throws
    func loadURL(for id: UUID) throws -> String?
    func deleteURL(for id: UUID) throws
}

/// Errors surfaced by `KeychainStore` without leaking secret URL contents.
public enum KeychainStoreError: Error, LocalizedError, Equatable, Sendable {
    case invalidUTF8Data
    case keychainError(operation: String, status: OSStatus, message: String)

    public var errorDescription: String? {
        switch self {
        case .invalidUTF8Data:
            return "Stored Keychain secret could not be decoded as UTF-8."
        case .keychainError(let operation, let status, let message):
            return "Keychain \(operation) failed (OSStatus \(status)): \(message)"
        }
    }
}

/// Legacy macOS Keychain storage (`kSecClassGenericPassword`) for secret profile URLs (`docs/05` §3).
///
/// Intentionally avoids `kSecUseDataProtectionKeychain`, which returns `errSecMissingEntitlement` (`-34018`)
/// on ad-hoc signed binaries without provisioning entitlements.
public final class KeychainStore: SecretStore, Sendable {
    public static let defaultService = "com.mavlessok.profiles"

    public let service: String

    public init(service: String = KeychainStore.defaultService) {
        self.service = service
    }

    internal func baseQuery(for id: UUID) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: id.uuidString
        ]
    }

    public func saveURL(_ url: String, for id: UUID) throws {
        let data = Data(url.utf8)
        let query = baseQuery(for: id)
        let updateAttributes: [String: Any] = [
            kSecValueData as String: data
        ]

        let updateStatus = SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }

        // Ad-hoc signed rebuilds change CDHash so legacy Keychain ACL rejects SecItemUpdate; recreate item under new signature.
        let aclMismatchStatuses: Set<OSStatus> = [
            errSecAuthFailed,
            errSecInteractionNotAllowed,
            errSecUserCanceled
        ]
        if updateStatus == errSecItemNotFound || aclMismatchStatuses.contains(updateStatus) {
            if aclMismatchStatuses.contains(updateStatus) {
                _ = SecItemDelete(query as CFDictionary)
            }
            var addQuery = query
            addQuery[kSecValueData as String] = data
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            if addStatus == errSecSuccess {
                return
            }
            if addStatus == errSecDuplicateItem {
                let retryStatus = SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary)
                if retryStatus == errSecSuccess {
                    return
                }
                throw KeychainStoreError.keychainError(
                    operation: "SecItemUpdate",
                    status: retryStatus,
                    message: Self.errorMessage(for: retryStatus)
                )
            }
            throw KeychainStoreError.keychainError(
                operation: "SecItemAdd",
                status: addStatus,
                message: Self.errorMessage(for: addStatus)
            )
        }

        throw KeychainStoreError.keychainError(
            operation: "SecItemUpdate",
            status: updateStatus,
            message: Self.errorMessage(for: updateStatus)
        )
    }

    public func loadURL(for id: UUID) throws -> String? {
        var query = baseQuery(for: id)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainStoreError.keychainError(
                operation: "SecItemCopyMatching",
                status: status,
                message: Self.errorMessage(for: status)
            )
        }
        guard let data = item as? Data,
              let url = String(data: data, encoding: .utf8)
        else {
            throw KeychainStoreError.invalidUTF8Data
        }
        return url
    }

    public func deleteURL(for id: UUID) throws {
        let status = SecItemDelete(baseQuery(for: id) as CFDictionary)
        if status == errSecSuccess || status == errSecItemNotFound {
            return
        }
        throw KeychainStoreError.keychainError(
            operation: "SecItemDelete",
            status: status,
            message: Self.errorMessage(for: status)
        )
    }

    private static func errorMessage(for status: OSStatus) -> String {
        (SecCopyErrorMessageString(status, nil) as String?) ?? "OSStatus \(status)"
    }
}
