/// What the server gave for a code, or for an older refresh token.
package struct Tokens: Sendable, Hidden {
    package let access: String
    package let refresh: String
    package let id: String
    /// How long the access token is good, counted from the answer.
    package let life: Duration

    package init(access: String, refresh: String, id: String, life: Duration) {
        self.access = access
        self.refresh = refresh
        self.id = id
        self.life = life
    }
}
