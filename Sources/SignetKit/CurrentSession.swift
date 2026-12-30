import SignetData
import SignetDomain

/// The one session that a client has at a time. Two of them could store their tokens over each other. So sign-ins,
/// sign-outs and unlocks take turns, and only the one whose turn it is changes the vault or the session.
actor CurrentSession {
    private let vault: Vault
    private let requests: ServerRequests
    private var keeper: TokenKeeper?
    private var unlocking: Task<Result<Session, SignInError>, Never>?
    private var isTaken = false
    private var line: [CheckedContinuation<Void, Never>] = []
    /// How many sign-ins and sign-outs wait for their turn.
    private var changes = 0

    init(vault: Vault, requests: ServerRequests) {
        self.vault = vault
        self.requests = requests
    }

    nonisolated func session(of user: String, _ keeper: TokenKeeper) async -> Session {
        await Session(user: user, isKept: keeper.isStored, keeper: keeper, requests: requests)
    }

    /// Stores a new sign-in in the place of the one before it, and begins its session.
    func begin(storing token: String, _ begin: @Sendable (_ isStored: Bool) -> TokenKeeper) async throws(SignInError) -> TokenKeeper {
        await endInTurn()
        defer { passTurn() }
        let new = begin(try await vault.keep(token))
        keeper = new
        return new
    }

    /// Ends the session, if there is one, and forgets the stored sign-in.
    func end() async throws(SignInError) {
        await endInTurn()
        defer { passTurn() }
        try await vault.forget()
    }

    /// Opens the stored sign-in. Whoever asks while the phone waits for a face gets the same session.
    func unlock(reason: String, _ begin: @escaping @Sendable (_ token: String) -> TokenKeeper) async throws(SignInError) -> Session {
        let running = unlocking ?? Task { await open(reason: reason, begin) }
        unlocking = running
        return try await running.value.get()
    }

    private func open(reason: String, _ begin: @Sendable (_ token: String) -> TokenKeeper) async -> Result<Session, SignInError> {
        await takeTurn()
        defer {
            unlocking = nil
            passTurn()
        }
        do throws(SignInError) {
            let token = try await vault.token(reason: reason)
            // If the session is still running, its token is this one or a newer one, so it goes on.
            let running = await keeper?.isOver == false ? keeper : nil
            // One that the server has ended may still delete its stored sign-in. That must not go on under the next one.
            if running == nil { await keeper?.finish() }
            // The user has signed out, or signed in again, while the phone waited for a face.
            guard changes == 0 else { throw .sessionEnded }
            let current = running ?? begin(token)
            keeper = current
            if await current.user == nil { try await current.newTokens() }
            guard let user = await current.user else { throw .sessionEnded }
            return await .success(session(of: user, current))
        } catch {
            return .failure(error)
        }
    }

    // MARK: Turns

    /// Takes the turn and ends the session. Afterwards nothing of that session can change the vault.
    private func endInTurn() async {
        changes += 1
        // A refresh that is going on gives up now, also the one of an unlock. A slow server must not hold up a sign-out.
        await keeper?.finish()
        await takeTurn()
        changes -= 1
        await keeper?.finish()
        keeper = nil
    }

    private func takeTurn() async {
        guard isTaken else {
            isTaken = true
            return
        }
        await withCheckedContinuation { line.append($0) }
    }

    private func passTurn() {
        if line.isEmpty { isTaken = false } else { line.removeFirst().resume() }
    }
}
