import Foundation

/// What the test server knows about itself, its apps and its made-up users.
public struct Settings: Sendable {
    public var issuer: String
    /// The known apps, each with the one address that its answers go to. The second app exists so that the drills
    /// have a real token that is meant for somebody else.
    public var apps: [String: String]
    /// Made-up names and passwords. They protect nothing.
    public var users: [String: String]
    /// Whether the server ends a session when a spent refresh token comes back. Only a drill turns this off.
    public var noticesReuse: Bool
    /// Whether the server looks at what a phone says about itself. Only a drill turns this off.
    public var readsReports: Bool

    public init(
        issuer: String = "https://localhost:8443",
        apps: [String: String] = [
            "signet-demo": "io.github.tommyonew.signet:/callback",
            "signet-neighbour": "io.github.tommyonew.neighbour:/callback",
        ],
        users: [String: String] = ["ayu": "made-up-1", "bima": "made-up-2"],
        noticesReuse: Bool = true,
        readsReports: Bool = true
    ) {
        self.issuer = issuer
        self.apps = apps
        self.users = users
        self.noticesReuse = noticesReuse
        self.readsReports = readsReports
    }
}
