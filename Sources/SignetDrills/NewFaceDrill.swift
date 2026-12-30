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
        let client = SignetClient(settings: .testServer, vault: vault, send: HTTPS.shared.send)
        let token: String
        do throws(SignInError) {
            token = try await signIn(client)
            guard try await client.unlock(reason: "Drill").refresh == token else { return .unclear("the phone kept something else") }
        } catch {
            return .unclear("Ayu couldn't sign in and open the stored sign-in: \(error)")
        }

        await phone.enroll(Visitor.bima.name)
        await phone.isShown(Visitor.bima.name)
        do throws(SignInError) {
            return try await client.unlock(reason: "Drill").refresh == token ? .succeeded : .unclear("something else was opened")
        } catch .nothingStored {
        } catch {
            return .unclear("stopped by something else: \(error)")
        }

        // The defence must not lock Ayu out: a new sign-in works, and the phone keeps it.
        await phone.isShown(Visitor.ayu.name)
        do throws(SignInError) {
            let newToken = try await signIn(client)
            return try await client.unlock(reason: "Drill").refresh == newToken ? .refused : .unclear("the new sign-in wasn't kept")
        } catch {
            return .unclear("Ayu can't sign in again: \(error)")
        }
    }

    @MainActor
    private static func signIn(_ client: SignetClient) async throws(SignInError) -> String {
        try await client.signIn { page, _ in try await Visitor.ayu.signIn(on: page) }.tokens.refresh
    }
}

/// D5 on a real iPhone, with its own Keychain. Only a person can add a face, so it takes two starts of the app. The
/// stored text is made up, because the phone can't reach the test server.
enum NewFaceOnPhone {
    private static let text = "made-up"

    private static let real = Vault(settings: .testServer, store: Keychain())
    private static let weakened: Vault = {
        var settings = SignInSettings.testServer
        settings.clientID += "-weakened"
        return Vault(settings: settings, store: Keychain(), lock: .anyFace)
    }()

    /// Before the new face: both items are stored, and both open. Otherwise the second start would prove nothing.
    static func save() async -> Bool {
        for (name, vault) in [("the library's lock", real), ("the weakened lock", weakened)] {
            guard await vault.keep(text) else {
                print("D5  Not stored with \(name). Does this iPhone have a passcode and Face ID?")
                return false
            }
            let opened = await open(vault, reason: "Test 1: \(name)")
            print("D5  Before the new face, with \(name): \(opened.map { "it stays closed (\($0))" } ?? "it opens")")
            guard opened == nil else { return false }
        }
        return true
    }

    /// After the new face: the real one must be gone, and the weakened one must still open.
    static func attack() async -> Bool {
        let refusal = await open(real, reason: "Test 2: the library's lock"), control = await open(weakened, reason: "Test 2: the weakened lock")
        print("D5  After the new face, with the library's lock: \(refusal.map { "refused (\($0))" } ?? "NOT REFUSED")")
        print("        control, with a lock that takes every enrolled face: \(control.map { "REFUSED (\($0)), so this drill proves nothing" } ?? "it opens")")
        for vault in [real, weakened] { try? await vault.forget() }
        return refusal == .nothingStored && control == nil
    }

    /// Nil if the item opened.
    private static func open(_ vault: Vault, reason: String) async -> SignInError? {
        do throws(SignInError) {
            return try await vault.token(reason: reason) == text ? nil : .unreadableAnswer
        } catch {
            return error
        }
    }
}
