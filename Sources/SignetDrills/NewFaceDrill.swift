import Foundation
import Security
import SignetData
import SignetDomain
import SignetKit

extension ItemLock {
    /// The weakened lock: every face that is enrolled opens the item, also one that was added later.
    static let anyFace = ItemLock(accessible: enrolledNow.accessible, flags: .biometryAny)
}

extension Drill {
    /// Ayu signs in, and the phone keeps the sign-in. Then the attacker, who knows the passcode, adds a face of their
    /// own and opens the app. The phone is a model here, because the simulator's Keychain never asks for a face.
    static let newFace = Drill(
        id: "D5", title: "Adds a new face to the phone, played by a model", weakness: "with a lock that takes every enrolled face",
        attacks: [Attack(name: "a new face", defence: "the token was stored for other faces", make: addFace)])

    @MainActor
    private static func addFace(_ version: Version) async -> Outcome {
        let phone = ModelPhone(faces: [Visitor.ayu.name], face: Visitor.ayu.name)
        let vault = switch version {
        case .real: Vault(settings: .testServer, store: phone)
        case .weakened: Vault(settings: .testServer, store: phone, lock: .anyFace)
        }
        // Another start of the app, with nothing in memory.
        let client = SignetClient(settings: .testServer, vault: vault, send: HTTPS.shared.send)
        do throws(SignInError) {
            guard try await signInAndUnlock(vault) else { return .unclear("the phone kept something else") }
        } catch {
            return .unclear("Ayu couldn't sign in and open the stored sign-in: \(error)")
        }

        await phone.enroll(Visitor.bima.name)
        await phone.isShown(Visitor.bima.name)
        do throws(SignInError) {
            return try await client.unlock(reason: "Drill").user == Visitor.ayu.name ? .succeeded : .unclear("something else was opened")
        } catch .nothingStored {
        } catch {
            return .unclear("stopped by something else: \(error)")
        }

        // The defence must not lock Ayu out: a new sign-in works, and the phone keeps it.
        await phone.isShown(Visitor.ayu.name)
        do throws(SignInError) {
            return try await signInAndUnlock(vault) ? .refused : .unclear("the new sign-in wasn't kept")
        } catch {
            return .unclear("Ayu can't sign in again: \(error)")
        }
    }

    /// Whether Ayu can sign in, and open the stored sign-in in the next start of the app.
    @MainActor
    private static func signInAndUnlock(_ vault: Vault) async throws(SignInError) -> Bool {
        func start() -> SignetClient { SignetClient(settings: .testServer, vault: vault, send: HTTPS.shared.send) }
        let session = try await start().signIn { page, _ in try await Visitor.ayu.signIn(on: page) }
        guard session.isKept else { return false }
        return try await start().unlock(reason: "Drill").user == Visitor.ayu.name
    }
}

/// D5 on a real iPhone, with its own Keychain. Only a person can add a face, so it takes two starts of the app. The
/// stored text is made up, because the phone can't reach the test server.
enum NewFaceOnPhone {
    /// The phone's Keychain, which also writes down why an item stays closed.
    private struct Witness: ItemStore {
        private let keychain = Keychain()

        func add(_ item: Data, as name: String, lock: ItemLock) async throws(ItemError) { try await keychain.add(item, as: name, lock: lock) }
        func replace(_ item: Data, as name: String, lock: ItemLock) async throws(ItemError) { try await keychain.replace(item, as: name, lock: lock) }
        func holds(_ name: String) async -> Bool { await keychain.holds(name) }
        func remove(_ name: String) async throws(ItemError) { try await keychain.remove(name) }

        func open(_ name: String, reason: String) async throws(ItemError) -> Data {
            do throws(ItemError) {
                return try await keychain.open(name, reason: reason)
            } catch {
                NewFaceOnPhone.say("        the Keychain says: \(error)")
                throw error
            }
        }
    }

    private static let text = "made-up"

    /// Writes a line at once, so that the log shows what the phone is waiting for.
    private static func say(_ line: String) {
        print(line)
        fflush(nil)
    }

    private static let real = Vault(settings: .testServer, store: Witness())
    private static let weakened: Vault = {
        var settings = SignInSettings.testServer
        settings.clientID += "-weakened"
        return Vault(settings: settings, store: Witness(), lock: .anyFace)
    }()

    /// Before the new face: both items are stored, and both open. Otherwise the second start would prove nothing.
    static func save() async -> Bool {
        for (name, vault) in [("the library's lock", real), ("the weakened lock", weakened)] {
            guard (try? await vault.keep(text)) == true, await vault.holdsToken else {
                say("D5  Not stored with \(name). Does this iPhone have a passcode and Face ID?")
                return false
            }
            let problem = await open(vault, reason: "Before the new face, with \(name)")
            say("D5  Before the new face, with \(name): \(problem.map { "it stays closed (\($0))" } ?? "it opens")")
            guard problem == nil else { return false }
        }
        return true
    }

    /// After the new face: the real one must be gone, and the weakened one must still open. Both are deleted only after
    /// that, so a second try is possible if nobody looked at the phone in time. At the end the user signs in again.
    static func attack() async -> Bool {
        // The app asks this at its start, without a question to the user.
        let isThere = await real.holdsToken
        say("D5  After the new face, the phone says that the library's item is \(isThere ? "STILL THERE" : "gone")")
        let refusal = await open(real, reason: "After the new face, with the library's lock")
        say("D5  After the new face, with the library's lock: \(refusal.map { "refused (\($0))" } ?? "NOT REFUSED")")
        let control = await open(weakened, reason: "After the new face, with the weakened lock")
        say("        control, with a lock that takes every enrolled face: \(control.map { "REFUSED (\($0)), so this drill proves nothing yet" } ?? "it opens")")
        guard refusal == .nothingStored, control == nil else {
            say("        The drill deleted nothing, so you can try this half again.")
            return false
        }
        let isKept = (try? await real.keep(text)) == true, problem = await open(real, reason: "A new sign-in, with the library's lock")
        say("D5  A new sign-in is \(isKept ? "stored" : "NOT STORED"), and \(problem.map { "it stays closed (\($0))" } ?? "it opens")")
        for vault in [real, weakened] { try? await vault.forget() }
        return !isThere && isKept && problem == nil
    }

    /// Nil if the item opened. It asks three times, because a face is easily missed.
    private static func open(_ vault: Vault, reason: String) async -> SignInError? {
        var problem: SignInError?
        for _ in 1...3 {
            say("        the phone may ask for a face now: \(reason)")
            do throws(SignInError) {
                return try await vault.token(reason: reason) == text ? nil : .unreadableAnswer
            } catch {
                problem = error
                guard error == .notUnlocked else { break }
            }
        }
        return problem
    }
}
