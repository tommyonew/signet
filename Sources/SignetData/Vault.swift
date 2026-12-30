import Foundation
import Security
import SignetDomain

/// What a stored item asks for before it opens.
package struct ItemLock: Sendable, Equatable {
    /// When the phone may open the item at all. It is one of the values of `kSecAttrAccessible`.
    package let accessible: String
    /// Who may open it.
    package let flags: SecAccessControlCreateFlags

    package init(accessible: String, flags: SecAccessControlCreateFlags) {
        self.accessible = accessible
        self.flags = flags
    }

    /// Only a face or finger that is enrolled now opens the item. The phone must have a passcode, and the item never
    /// moves to another phone.
    package static let enrolledNow = ItemLock(
        accessible: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String, flags: .biometryCurrentSet)
}

package enum ItemError: Error, Equatable {
    /// There is no such item, or it was made for other faces or fingers.
    case missing
    /// The item is there, but it stays closed: the face didn't match, or the user closed the question. The number is
    /// the Keychain's own reason.
    case closed(OSStatus)
    /// The phone can't do it, for example because it has no passcode.
    case refused
}

/// Keeps small secrets on the phone. `Keychain` is the real one.
package protocol ItemStore: Sendable {
    func add(_ item: Data, as name: String, lock: ItemLock) async throws(ItemError)
    /// Opens an item. The phone asks for a face or finger if the lock of the item wants one.
    func open(_ name: String, reason: String) async throws(ItemError) -> Data
    /// Whether there is such an item. The phone asks for nothing.
    func holds(_ name: String) async -> Bool
    /// Puts an item in the place of an older one. If there is none any more, it adds nothing and says `.missing`. Nothing
    /// else can happen to the item in between.
    func replace(_ item: Data, as name: String, lock: ItemLock) async throws(ItemError)
    /// Afterwards there is no such item, whether there was one or not.
    func remove(_ name: String) async throws(ItemError)
}

/// Keeps the refresh token while the app is closed. Nothing else is stored.
package struct Vault: Sendable {
    private let name: String
    package let store: any ItemStore
    package let lock: ItemLock

    /// - Parameter lock: only a drill asks for another one.
    package init(settings: SignInSettings, store: any ItemStore, lock: ItemLock = .enrolledNow) {
        name = "\(settings.clientID) at \(settings.issuer)"
        self.store = store
        self.lock = lock
    }

    /// Stores a token in the place of the one before it, and says whether that worked. If the phone can't lock it as
    /// it should be, the token isn't stored at all.
    package func keep(_ token: String) async throws(SignInError) -> Bool {
        // First of all the old token goes. It may belong to somebody else, so it must not outlive this sign-in.
        try await forget()
        do throws(ItemError) {
            try await store.add(Data(token.utf8), as: name, lock: lock)
            return true
        } catch {
            return false
        }
    }

    /// Stores the token of a refresh, and says whether that worked. If the phone doesn't hold the older one any more, the
    /// user has signed out, or a face was added. Then a new token must not bring the sign-in back.
    package func renew(_ token: String) async throws(SignInError) -> Bool {
        do throws(ItemError) {
            try await store.replace(Data(token.utf8), as: name, lock: lock)
            return true
        } catch .missing {
            throw .nothingStored
        } catch {
            return false
        }
    }

    package func token(reason: String) async throws(SignInError) -> String {
        do throws(ItemError) {
            return String(decoding: try await store.open(name, reason: reason), as: UTF8.self)
        } catch .missing {
            throw .nothingStored
        } catch {
            throw .notUnlocked
        }
    }

    package var holdsToken: Bool {
        get async { await store.holds(name) }
    }

    package func forget() async throws(SignInError) {
        do {
            try await store.remove(name)
        } catch {
            throw .notForgotten
        }
    }
}
