/// What the server gave for a code, or for an older refresh token.
package struct Tokens: Sendable, Hidden {
    package let access: String
    package let refresh: String
    package let id: String
    /// When the access token stops being good. The clock goes on while the phone sleeps.
    package let end: ContinuousClock.Instant

    /// Holds nothing.
    package static let none = Tokens(access: "", refresh: "", id: "", end: .now)

    package init(access: String, refresh: String, id: String, end: ContinuousClock.Instant) {
        self.access = access
        self.refresh = refresh
        self.id = id
        self.end = end
    }
}
