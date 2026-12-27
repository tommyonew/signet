import Foundation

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

    /// An address on the server. Codes and tokens go there, so nothing but `https` will do.
    package func address(_ name: String, query: String? = nil) throws(SignInError) -> URL {
        guard var parts = URLComponents(string: issuer), parts.scheme?.lowercased() == "https",
              let host = parts.host, !host.isEmpty, parts.query == nil, parts.fragment == nil else { throw .unusableSettings }
        parts.path += (parts.path.hasSuffix("/") ? "" : "/") + name
        parts.percentEncodedQuery = query
        guard let address = parts.url else { throw .unusableSettings }
        return address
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
