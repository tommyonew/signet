import Foundation

/// What the test server knows about itself, its one app and its made-up users.
public struct Settings: Sendable {
    public var issuer: String
    public var clientID: String
    public var redirectURI: String
    /// Made-up names and passwords. They protect nothing.
    public var users: [String: String]

    public init(
        issuer: String = "https://localhost:8443",
        clientID: String = "signet-demo",
        redirectURI: String = "io.github.tommyonew.signet:/callback",
        users: [String: String] = ["ayu": "made-up-1", "bima": "made-up-2"]
    ) {
        self.issuer = issuer
        self.clientID = clientID
        self.redirectURI = redirectURI
        self.users = users
    }
}
