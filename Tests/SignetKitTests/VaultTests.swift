import Foundation
import LocalAuthentication
import Security
import SignetData
import SignetDomain
import SignetDrills
import SignetKit
import Testing

extension Vault {
    /// For tests that are about something else.
    static var test: Vault { Vault(settings: .test, store: ModelPhone()) }
}

/// A phone that keeps what it has: nothing can be deleted there any more.
private actor StuckPhone: ItemStore {
    private(set) var items: [String: Data] = [:]

    func add(_ item: Data, as name: String, lock: ItemLock) throws(ItemError) {
        guard items[name] == nil else { throw .refused }
        items[name] = item
    }

    func open(_ name: String, reason: String) throws(ItemError) -> Data {
        guard let item = items[name] else { throw .missing }
        return item
    }

    func holds(_ name: String) -> Bool { items[name] != nil }
    func remove(_ name: String) throws(ItemError) { guard items[name] == nil else { throw .refused } }
    func replace(_ item: Data, as name: String, lock: ItemLock) throws(ItemError) { throw items[name] == nil ? .missing : .refused }
}

/// A phone whose Keychain answers nothing but errors.
private struct BrokenPhone: ItemStore {
    func add(_ item: Data, as name: String, lock: ItemLock) throws(ItemError) { throw .refused }
    func open(_ name: String, reason: String) throws(ItemError) -> Data { throw .closed(errSecAuthFailed) }
    func holds(_ name: String) -> Bool { false }
    func remove(_ name: String) throws(ItemError) { throw .refused }
    func replace(_ item: Data, as name: String, lock: ItemLock) throws(ItemError) { throw .refused }
}

@Suite("The vault")
struct VaultTests {
    private let phone = ModelPhone()

    private func vault(_ phone: any ItemStore) -> Vault { Vault(settings: .test, store: phone) }

    @Test("can’t read a token that was saved for other faces")
    func otherFaces() async throws {
        let vault = vault(phone)
        let isKept = try await vault.keep("refresh-1")
        #expect(isKept)
        let before = try await vault.token(reason: "Test")
        #expect(before == "refresh-1")

        await phone.enroll("bima")

        // Neither the new face nor the old one opens it.
        for face in ["bima", "ayu"] {
            await phone.isShown(face)
            await #expect(throws: SignInError.nothingStored) { _ = try await vault.token(reason: "Test") }
        }
        let holdsToken = await vault.holdsToken
        #expect(!holdsToken)
    }

    @Test("can’t read a token after a face was removed, or the passcode")
    func fewerFaces() async throws {
        for change in [{ await $0.remove(face: "ayu") }, { await $0.losesItsPasscode() }] as [@Sendable (ModelPhone) async -> Void] {
            let phone = ModelPhone(), vault = vault(phone)
            _ = try await vault.keep("refresh-1")
            await change(phone)
            await #expect(throws: SignInError.nothingStored) { _ = try await vault.token(reason: "Test") }
        }
    }

    @Test("asks for the strictest lock that Apple has")
    func lock() async throws {
        _ = try await vault(phone).keep("refresh-1")
        let locks = await phone.locks
        #expect(locks == [ItemLock(accessible: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly as String, flags: .biometryCurrentSet)])
    }

    @Test("asks for a face, and says why")
    func question() async throws {
        let vault = vault(phone)
        _ = try await vault.keep("refresh-1")
        _ = await vault.holdsToken
        let none = await phone.questions
        #expect(none.isEmpty)
        _ = try await vault.token(reason: "Opens your sign-in")
        let questions = await phone.questions
        #expect(questions == ["Opens your sign-in"])
    }

    @Test("keeps the token when a face doesn’t match or the question is closed", arguments: ["bima", nil])
    func closed(face: String?) async throws {
        let vault = vault(phone)
        _ = try await vault.keep("refresh-1")
        await phone.isShown(face)
        await #expect(throws: SignInError.notUnlocked) { _ = try await vault.token(reason: "Test") }
        await phone.isShown("ayu")
        let token = try await vault.token(reason: "Test")
        #expect(token == "refresh-1")
    }

    @Test("stores nothing on a phone that can’t lock it", arguments: [
        ModelPhone(hasPasscode: false), ModelPhone(faces: []),
    ])
    func noLock(phone: ModelPhone) async throws {
        let isKept = try await vault(phone).keep("refresh-1")
        #expect(!isKept)
        let contents = await phone.contents
        #expect(contents.isEmpty)
    }

    @Test("puts a new token in the place of the old one")
    func replace() async throws {
        let vault = vault(phone)
        _ = try await vault.keep("refresh-1")
        let isKept = try await vault.keep("refresh-2")
        #expect(isKept)
        let contents = await phone.contents
        #expect(contents == ["refresh-2"])
    }

    /// Otherwise the next start of the app would open the account of whoever signed in before.
    @Test("drops the old token even if it can’t store the new one")
    func replaceWithoutLock() async throws {
        let vault = vault(phone)
        _ = try await vault.keep("refresh-1")
        await phone.remove(face: "ayu")
        let isKept = try await vault.keep("refresh-2")
        #expect(!isKept)
        let contents = await phone.contents
        #expect(contents.isEmpty)
    }

    @Test("keeps the tokens of two apps and of two servers apart")
    func names() async throws {
        var otherApp = SignInSettings.test, otherServer = SignInSettings.test
        otherApp.clientID = "signet-neighbour"
        otherServer.issuer = "https://other.example"
        for (number, settings) in [SignInSettings.test, otherApp, otherServer].enumerated() {
            _ = try await Vault(settings: settings, store: phone).keep("refresh-\(number)")
        }
        let first = try await vault(phone).token(reason: "Test")
        #expect(first == "refresh-0")
        try await vault(phone).forget()
        let contents = await phone.contents.sorted()
        #expect(contents == ["refresh-1", "refresh-2"])
    }

    @Test("says so when it can’t forget the token")
    func broken() async {
        await #expect(throws: SignInError.notForgotten) { try await vault(BrokenPhone()).forget() }
        await #expect(throws: SignInError.notForgotten) { _ = try await vault(BrokenPhone()).keep("refresh-1") }
    }
}

@Suite("The Keychain")
struct KeychainTests {
    /// These run on a Mac, where a test can't use the phone's Keychain. So they check what it is asked for.
    @Test("gets every new item with its lock, for this phone only")
    func newItem() throws {
        let item = try #require(Keychain.newItem(Data("refresh-1".utf8), as: "name-1", lock: .enrolledNow))
        func access(_ accessible: CFString, _ flags: SecAccessControlCreateFlags) throws -> SecAccessControl {
            try #require(SecAccessControlCreateWithFlags(nil, accessible, flags, nil))
        }
        let given = try #require(item[kSecAttrAccessControl]) as CFTypeRef
        let isRight = try CFEqual(given, access(kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet))
        #expect(isRight)
        // The control: other locks aren't equal to this one.
        for other in try [
            access(kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryAny), access(kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, []),
            access(kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet),
        ] {
            let isAlike = CFEqual(given, other)
            #expect(!isAlike)
        }
        #expect(item[kSecAttrAccount] as? String == "name-1")
        #expect(item[kSecValueData] as? Data == Data("refresh-1".utf8))
        // On a Mac, the login Keychain would be used without this.
        #expect(item[kSecUseDataProtectionKeychain] as? Bool == true)
        #expect(item[kSecAttrSynchronizable] == nil)
    }

    @Test("asks the user with the app’s reason, and only when an item is opened")
    func question() throws {
        let opening = Keychain.question("name-1", reason: "Opens your sign-in")
        let context = try #require(opening[kSecUseAuthenticationContext] as? LAContext)
        #expect(context.localizedReason == "Opens your sign-in")
        #expect(!context.interactionNotAllowed)
        #expect(opening[kSecReturnData] as? Bool == true)

        let looking = Keychain.question("name-1", reason: nil)
        let silent = try #require(looking[kSecUseAuthenticationContext] as? LAContext)
        #expect(silent.interactionNotAllowed)
        #expect(looking[kSecReturnData] == nil)
    }

    @Test("has its answers read as Apple describes them", arguments: [
        (errSecItemNotFound, ItemError.missing), (errSecAuthFailed, .closed(errSecAuthFailed)), (errSecUserCanceled, .closed(errSecUserCanceled)),
        (errSecInteractionNotAllowed, .closed(errSecInteractionNotAllowed)), (errSecSuccess, nil),
    ] as [(OSStatus, ItemError?)])
    func answers(status: OSStatus, expected: ItemError?) {
        #expect(Keychain.problem(opening: status) == expected)
    }

    @Test("knows from the answer whether an item is there, and whether it is gone")
    func thereOrGone() {
        let all = [errSecSuccess, errSecInteractionNotAllowed, errSecItemNotFound, errSecAuthFailed, errSecMissingEntitlement]
        #expect(all.map(Keychain.isThere) == [true, true, false, false, false])
        #expect(all.map(Keychain.isGone) == [true, false, true, false, false])
    }
}

@MainActor
@Suite("A stored sign-in")
struct StoredSignInTests {
    private struct AnyToken: IDTokenReader {
        func user(in token: String, nonce: String?) -> String { "ayu" }
    }

    private struct NoToken: IDTokenReader {
        func user(in token: String, nonce: String?) throws(SignInError) -> String { throw .untrustedIDToken }
    }

    private let phone = ModelPhone()

    private func client(_ phone: any ItemStore, reader: any IDTokenReader = AnyToken(), server: FakeServer = FakeServer()) -> SignetClient {
        SignetClient(settings: .test, newValues: { .madeUp }, reader: reader, vault: Vault(settings: .test, store: phone), send: server.send)
    }

    private func signIn(_ client: SignetClient) async throws -> Session {
        try await client.signIn { _, _ in try #require(URL(string: "io.github.tommyonew.signet:/callback?code=code-1&state=state-1")) }
    }

    /// An app can't store its token elsewhere or with a weaker lock, because its only way to make a client sets both.
    @Test("goes into the Keychain in every app")
    func asAnAppGetsIt() {
        let vault = SignetClient(settings: .test).vault
        #expect(vault.store is Keychain)
        #expect(vault.lock == .enrolledNow)
    }

    @Test("opens again in a later start of the app, and holds nothing but the refresh token")
    func later() async throws {
        let isThereBefore = await client(phone).hasStoredSignIn
        #expect(!isThereBefore)
        let session = try await signIn(client(phone))
        #expect(session.isKept)
        let contents = await phone.contents
        #expect(contents == ["refresh-1"])

        let later = client(phone)
        let isThere = await later.hasStoredSignIn
        #expect(isThere)
        let stored = try await later.unlock(reason: "Test")
        #expect(await stored.tokens.refresh == "refresh-1")
        #expect(!"\(stored) \(String(reflecting: stored))".contains("refresh-1"))
    }

    @Test("needs a new sign-in after a face was added")
    func otherFaces() async throws {
        let client = client(phone)
        _ = try await signIn(client)
        await phone.enroll("bima")
        let isThere = await client.hasStoredSignIn
        #expect(!isThere)
        await #expect(throws: SignInError.nothingStored) { _ = try await client.unlock(reason: "Test") }
        // The user signs in again, and then it opens for everybody who is enrolled now.
        _ = try await signIn(client)
        let stored = try await client.unlock(reason: "Test")
        #expect(await stored.tokens.refresh == "refresh-1")
    }

    @Test("isn’t kept on a phone that can’t lock it, but the user is signed in")
    func noLock() async throws {
        let session = try await signIn(client(ModelPhone(hasPasscode: false)))
        #expect(session.user == "ayu")
        #expect(!session.isKept)
    }

    /// Otherwise the user would believe that the phone keeps nothing, and the next start would open the other account.
    @Test("fails if the one before it can’t be deleted")
    func stuck() async throws {
        let phone = StuckPhone()
        try await phone.add(Data("refresh-0".utf8), as: "signet-demo at https://localhost:8443", lock: .enrolledNow)
        await #expect(throws: SignInError.notForgotten) { _ = try await signIn(client(phone)) }
        await #expect(throws: SignInError.notForgotten) { try await client(phone).signOut() }
    }

    @Test("isn’t made by a sign-in that fails")
    func failed() async {
        await #expect(throws: SignInError.untrustedIDToken) { _ = try await signIn(client(phone, reader: NoToken())) }
        await #expect(throws: SignInError.refusedByServer) { _ = try await signIn(client(phone, server: FakeServer(status: 400))) }
        let contents = await phone.contents
        #expect(contents.isEmpty)
    }

    @Test("is gone after the user signs out")
    func signOut() async throws {
        let client = client(phone)
        _ = try await signIn(client)
        try await client.signOut()
        let contents = await phone.contents
        #expect(contents.isEmpty)
        await #expect(throws: SignInError.nothingStored) { _ = try await client.unlock(reason: "Test") }
        // Signing out twice is no failure.
        try await client.signOut()
    }
}
