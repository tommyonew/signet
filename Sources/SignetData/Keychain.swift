import Foundation
import LocalAuthentication
import Security

/// The Keychain of this phone.
package struct Keychain: ItemStore {
    /// Keeps the items of this library apart from the app's own.
    private static let service = "SignetKit"
    /// One change at a time.
    private static let changes = DispatchQueue(label: "SignetKit.Keychain", qos: .userInitiated)

    package init() {}

    package func add(_ item: Data, as name: String, lock: ItemLock) async throws(ItemError) {
        guard await Self.away(on: Self.changes, { Self.put(item, as: name, lock: lock) }) == errSecSuccess else { throw .refused }
    }

    package func replace(_ item: Data, as name: String, lock: ItemLock) async throws(ItemError) {
        let status = await Self.away(on: Self.changes) {
            guard Self.isThere(SecItemCopyMatching(Self.question(name, reason: nil) as CFDictionary, nil)) else { return errSecItemNotFound }
            let status = SecItemDelete(Self.query(name) as CFDictionary)
            return Self.isGone(status) ? Self.put(item, as: name, lock: lock) : errSecDuplicateItem
        }
        guard status != errSecItemNotFound else { throw .missing }
        guard status == errSecSuccess else { throw .refused }
    }

    package func open(_ name: String, reason: String) async throws(ItemError) -> Data {
        let (status, item) = await Self.away {
            var found: CFTypeRef?
            let status = SecItemCopyMatching(Self.question(name, reason: reason) as CFDictionary, &found)
            return (status, found as? Data)
        }
        if let problem = Self.problem(opening: status) { throw problem }
        guard let item else { throw .closed(status) }
        return item
    }

    package func holds(_ name: String) async -> Bool {
        Self.isThere(await Self.away { SecItemCopyMatching(Self.question(name, reason: nil) as CFDictionary, nil) })
    }

    package func remove(_ name: String) async throws(ItemError) {
        let status = await Self.away(on: Self.changes) { SecItemDelete(Self.query(name) as CFDictionary) }
        guard Self.isGone(status) else { throw .refused }
    }

    private static func put(_ item: Data, as name: String, lock: ItemLock) -> OSStatus {
        newItem(item, as: name, lock: lock).map { SecItemAdd($0 as CFDictionary, nil) } ?? errSecParam
    }

    // What the Keychain's answers mean, apart from the calls, so that a test on a Mac can check them.

    package static func problem(opening status: OSStatus) -> ItemError? {
        switch status {
        case errSecSuccess: nil
        case errSecItemNotFound: .missing
        default: .closed(status)
        }
    }

    /// An item that would need a face to open is there too.
    package static func isThere(_ status: OSStatus) -> Bool { status == errSecSuccess || status == errSecInteractionNotAllowed }

    package static func isGone(_ status: OSStatus) -> Bool { status == errSecSuccess || status == errSecItemNotFound }

    /// Asks for an item. With a reason, the phone may ask the user, and gives the content. Without one, it only says
    /// whether the item is there.
    package static func question(_ name: String, reason: String?) -> [CFString: Any] {
        let context = LAContext()
        var query = query(name)
        query[kSecUseAuthenticationContext] = context
        if let reason {
            context.localizedReason = reason
            query[kSecReturnData] = true
        } else {
            context.interactionNotAllowed = true
        }
        return query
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

    /// Runs a call on another thread, because it blocks, for as long as the phone asks for a face.
    private static func away<Value: Sendable>(
        on queue: DispatchQueue = .global(qos: .userInitiated), _ call: @escaping @Sendable () -> Value
    ) async -> Value {
        await withCheckedContinuation { done in
            queue.async { done.resume(returning: call()) }
        }
    }
}
