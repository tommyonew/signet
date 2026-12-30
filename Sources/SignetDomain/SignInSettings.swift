import Foundation

/// Which server the app signs in to, and as which app.
public struct SignInSettings: Sendable, Equatable {
    /// The server's address. It must start with `https`.
    public var issuer: String
    public var clientID: String
    /// Where the sign-in page sends its answer. RFC 8252 asks for a scheme built from a domain you control.
    public var callback: String
    /// The server's keys that the app knows: the one in use and at least one backup, whose private key the server keeps
    /// apart. Each is the Base64 SHA-256 of a P-256 public key in DER. Without two of them, nobody can sign in, because
    /// an app with one pin stops working on the day the server needs another key.
    public var pins: Set<String>

    public init(issuer: String, clientID: String, callback: String, pins: Set<String>) {
        self.issuer = issuer
        self.clientID = clientID
        self.callback = callback
        self.pins = pins
    }

    /// An address on the server. Codes and tokens go there, so nothing but `https` will do.
    package func address(_ name: String, query: String? = nil) throws(SignInError) -> URL {
        guard pins.count >= 2, pins.allSatisfy(Pin.isOne) else { throw .unusableSettings }
        guard var parts = URLComponents(string: issuer), parts.scheme?.lowercased() == "https",
              let host = parts.host, !host.isEmpty, parts.query == nil, parts.fragment == nil else { throw .unusableSettings }
        parts.path += (parts.path.hasSuffix("/") ? "" : "/") + name
        parts.percentEncodedQuery = query
        guard let address = parts.url else { throw .unusableSettings }
        return address
    }

    /// Whether an address is on the server, so that the access token may go there.
    package func isOnServer(_ address: URL) -> Bool {
        guard let server = URLComponents(string: issuer), let parts = URLComponents(url: address, resolvingAgainstBaseURL: true),
              parts.scheme?.lowercased() == "https", parts.user == nil, parts.password == nil,
              let host = parts.host, !host.isEmpty else { return false }
        return host.lowercased() == server.host?.lowercased() && parts.port ?? 443 == server.port ?? 443
    }

    /// The callback address, if it has a scheme of its own and leaves room for the answer.
    var callbackParts: URLComponents? {
        guard var parts = URLComponents(string: callback), let scheme = parts.scheme?.lowercased(),
              scheme != "http", scheme != "https", parts.query == nil, parts.fragment == nil else { return nil }
        // Upper and lower case mean the same in a scheme, and nowhere else in the address.
        parts.scheme = scheme
        return parts
    }
}
