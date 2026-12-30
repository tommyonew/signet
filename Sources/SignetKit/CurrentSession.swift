import SignetData
import SignetDomain

/// The one session that a client has at a time. Two of them could store their tokens over each other.
actor CurrentSession {
    private var keeper: TokenKeeper?
    private var unlocking: Task<Result<Session, SignInError>, Never>?

    /// Ends the session, if there is one. Afterwards nothing of it can change the vault.
    func end() async {
        let old = keeper
        keeper = nil
        await old?.finish()
    }

    func begin(_ new: TokenKeeper) { keeper = new }

    /// Opens the stored sign-in. Whoever asks while the phone waits for a face gets the same session.
    func unlock(_ vault: Vault, reason: String, begin: @escaping @Sendable (String) -> TokenKeeper) async throws(SignInError) -> Session {
        let running = unlocking ?? Task { await open(vault, reason: reason, begin: begin) }
        unlocking = running
        return try await running.value.get()
    }

    private func open(_ vault: Vault, reason: String, begin: @Sendable (String) -> TokenKeeper) async -> Result<Session, SignInError> {
        defer { unlocking = nil }
        do throws(SignInError) {
            let token = try await vault.token(reason: reason)
            // If the session is still running, its token is this one or a newer one, so it goes on.
            let current: TokenKeeper
            if let keeper, await !keeper.isOver { current = keeper } else { current = begin(token) }
            keeper = current
            if await current.user == nil { try await current.newTokens() }
            guard let user = await current.user else { return .failure(.sessionEnded) }
            return .success(Session(user: user, isKept: true, keeper: current))
        } catch {
            return .failure(error)
        }
    }
}
