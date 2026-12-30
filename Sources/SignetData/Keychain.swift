import Foundation
import LocalAuthentication
import Security

/// The Keychain of this phone.
package struct Keychain: ItemStore {
    /// Keeps the items of this library apart from the app's own.
    private static let service = "SignetKit"

    package init() {}

    package func add(_ item: Data, as name: String, lock: ItemLock) async throws(ItemError) {
        let status = await Self.away {
            Self.newItem(item, as: name, lock: lock).map { SecItemAdd($0 as CFDictionary, nil) } ?? errSecParam
        }
        guard status == errSecSuccess else { throw .refused }
    }

    package func open(_ name: String, reason: String) async throws(ItemError) -> Data {
        let (status, item) = await Self.away {
            let context = LAContext()
            context.localizedReason = reason
            var query = Self.query(name), found: CFTypeRef?
            query[kSecUseAuthenticationContext] = context
            query[kSecReturnData] = true
            let status = SecItemCopyMatching(query as CFDictionary, &found)
            return (status, found as? Data)
        }
        guard status != errSecItemNotFound else { throw .missing }
        guard status == errSecSuccess, let item else { throw .closed(status) }
        return item
    }

    package func holds(_ name: String) async -> Bool {
        let status = await Self.away {
            let context = LAContext()
            context.interactionNotAllowed = true
            var query = Self.query(name)
            query[kSecUseAuthenticationContext] = context
            return SecItemCopyMatching(query as CFDictionary, nil)
        }
        // The item is there, but the phone would have to ask for a face to open it.
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    package func remove(_ name: String) async throws(ItemError) {
        let status = await Self.away { SecItemDelete(Self.query(name) as CFDictionary) }
        guard status == errSecSuccess || status == errSecItemNotFound else { throw .refused }
    }

    /// What the Keychain gets for a new item, or nil if there is no such lock.
    package static func newItem(_ item: Data, as name: String, lock: ItemLock) -> [CFString: Any]? {
        guard let access = SecAccessControlCreateWithFlags(nil, lock.accessible as CFString, lock.flags, nil) else { return nil }
        return query(name).merging([kSecAttrAccessControl: access, kSecValueData: item]) { $1 }
    }

    private static func query(_ name: String) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: name,
            // Without this, a Mac would use the login Keychain.
            kSecUseDataProtectionKeychain: true,
        ]
    }

    /// Runs a call on a thread of its own, because it blocks for as long as the phone asks for a face.
    private static func away<Value: Sendable>(_ call: @escaping @Sendable () -> Value) async -> Value {
        await withCheckedContinuation { done in
            DispatchQueue.global(qos: .userInitiated).async { done.resume(returning: call()) }
        }
    }
}
