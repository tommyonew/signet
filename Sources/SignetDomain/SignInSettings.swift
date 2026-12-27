/// Which server the app signs in to, and as which app.
public struct SignInSettings: Sendable, Equatable {
    /// The server's address. It must start with `https`.
    public var issuer: String
    public var clientID: String
    /// Where the sign-in page sends its answer. RFC 8252 asks for a scheme built from a domain you control.
    public var callback: String

    public init(issuer: String, clientID: String, callback: String) {
        self.issuer = issuer
        self.clientID = clientID
        self.callback = callback
    }
}
