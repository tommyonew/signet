import Foundation
import Security
import SignetData

/// Plays the Keychain of an iPhone, with the rules that Apple describes for the locks. It obeys the lock that it is
/// given, so a weaker lock lets a new face in. The simulator can't take its place, because its Keychain opens every
/// item without asking for a face.
package actor ModelPhone: ItemStore {
    private struct Item {
        let content: Data
        let lock: ItemLock
        let faces: Set<String>
    }

    private var items: [String: Item] = [:]
    private var faces: Set<String>
    private var hasPasscode: Bool
    private var face: String?
    package private(set) var questions: [String] = []

    /// - Parameter face: who looks at the phone when it asks. Nil closes the question.
    package init(faces: Set<String> = ["ayu"], hasPasscode: Bool = true, face: String? = "ayu") {
        self.faces = faces
        self.hasPasscode = hasPasscode
        self.face = face
    }

    package func enroll(_ name: String) { faces.insert(name) }
    package func remove(face name: String) { faces.remove(name) }
    package func isShown(_ name: String?) { face = name }
    package func losesItsPasscode() { hasPasscode = false }

    package var locks: [ItemLock] { items.values.map(\.lock) }
    package var contents: [String] { items.values.map { String(decoding: $0.content, as: UTF8.self) } }

    private func needsPasscode(_ lock: ItemLock) -> Bool {
        lock.accessible == kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String
    }

    /// An item that the phone can never open again counts as gone.
    private func item(_ name: String) -> Item? {
        guard let item = items[name], hasPasscode || !needsPasscode(item.lock) else { return nil }
        return item.lock.flags.contains(.biometryCurrentSet) && item.faces != faces ? nil : item
    }

    package func add(_ content: Data, as name: String, lock: ItemLock) throws(ItemError) {
        let needsFace = lock.flags.contains(.biometryCurrentSet) || lock.flags.contains(.biometryAny)
        guard items[name] == nil, hasPasscode || !needsPasscode(lock), !needsFace || !faces.isEmpty else { throw .refused }
        items[name] = Item(content: content, lock: lock, faces: faces)
    }

    package func replace(_ content: Data, as name: String, lock: ItemLock) throws(ItemError) {
        guard holds(name) else { throw .missing }
        remove(name)
        try add(content, as: name, lock: lock)
    }

    package func open(_ name: String, reason: String) throws(ItemError) -> Data {
        guard let item = item(name) else { throw .missing }
        if !item.lock.flags.isEmpty {
            questions.append(reason)
            guard let face, faces.contains(face) else { throw .closed(errSecAuthFailed) }
        }
        return item.content
    }

    package func holds(_ name: String) -> Bool { item(name) != nil }
    package func remove(_ name: String) { items[name] = nil }
}
