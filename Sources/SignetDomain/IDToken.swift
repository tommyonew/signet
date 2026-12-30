import CryptoKit
import Foundation

/// A key that the server publishes, in the form of RFC 7517. Any part may be missing, because the list can hold
/// kinds of keys that this library doesn't use.
package struct ServerKey: Decodable, Sendable {
    let kid, kty, crv, alg, use, x, y: String?

    /// The key, if it has this name and is made for ES256 signatures.
    func publicKey(named name: String) -> P256.Signing.PublicKey? {
        guard kid?.isExactly(name) == true, kty == "EC", crv == "P-256", alg ?? "ES256" == "ES256", use ?? "sig" == "sig",
              let x = x.flatMap({ Data(base64URL: $0) }), let y = y.flatMap({ Data(base64URL: $0) })
        else { return nil }
        return try? P256.Signing.PublicKey(rawRepresentation: x + y)
    }
}

/// Gives the user that an ID token names, or refuses the token.
package protocol IDTokenReader: Sendable {
    /// - Parameter nonce: the nonce of the sign-in. Nil for the ID token of a refresh, which must have none.
    func user(in token: String, nonce: String?) async throws(SignInError) -> String
}

/// The rules for an ID token, from OpenID Connect Core 1.0, section 3.1.3.7.
package struct IDTokenRules: Sendable {
    /// How many seconds the clocks of the phone and the server may differ.
    private static let leeway: TimeInterval = 60

    private struct Header: Decodable {
        private enum Name: CodingKey { case alg, kid, crit }

        let alg, kid: String
        /// Whether the token asks for something that its reader must know. This library knows nothing of that kind.
        let hasDemands: Bool

        init(from decoder: any Decoder) throws {
            let fields = try decoder.container(keyedBy: Name.self)
            alg = try fields.decode(String.self, forKey: .alg)
            kid = try fields.decode(String.self, forKey: .kid)
            hasDemands = fields.contains(.crit)
        }
    }

    private struct Claims: Decodable {
        let iss, sub: String
        let nonce: String?
        let aud: Audience
        let iat, exp: TimeInterval
    }

    /// Whom the token is meant for: one name, or a list of names.
    private struct Audience: Decodable {
        let names: [String]

        init(from decoder: any Decoder) throws {
            let value = try decoder.singleValueContainer()
            names = try (try? [value.decode(String.self)]) ?? value.decode([String].self)
        }
    }

    private let issuer: String
    private let clientID: String

    package init(issuer: String, clientID: String) {
        self.issuer = issuer
        self.clientID = clientID
    }

    /// The user that a token names, if this server made it for this app and this sign-in, and it is still good.
    package func user(in token: String, nonce: String?, keys: [ServerKey], now: Date) throws(SignInError) -> String {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        // The library checks with ES256 and nothing else. A token that names another way is refused, not obeyed.
        guard parts.count == 3, let header = Self.read(Header.self, from: parts[0]), header.alg == "ES256", !header.hasDemands,
              let bytes = Data(base64URL: parts[2]), let signature = try? P256.Signing.ECDSASignature(rawRepresentation: bytes)
        else { throw .untrustedIDToken }
        let signed = Data("\(parts[0]).\(parts[1])".utf8)
        guard keys.contains(where: { $0.publicKey(named: header.kid)?.isValidSignature(signature, for: signed) == true })
        else { throw .untrustedIDToken }

        // Only now is it clear that the server wrote the claims.
        let time = now.timeIntervalSince1970
        guard let claims = Self.read(Claims.self, from: parts[1]),
              claims.iss.isExactly(issuer), claims.aud.names.count == 1, claims.aud.names[0].isExactly(clientID),
              Self.isSame(claims.nonce, nonce), !claims.sub.isEmpty,
              claims.iat <= time + Self.leeway, claims.exp > time - Self.leeway else { throw .untrustedIDToken }
        return claims.sub
    }

    /// A token with a nonce belongs to a sign-in, so it is refused where none is expected, and the other way round.
    private static func isSame(_ nonce: String?, _ expected: String?) -> Bool {
        guard let nonce, let expected else { return nonce == nil && expected == nil }
        return nonce.isExactly(expected)
    }

    private static func read<Part: Decodable>(_ type: Part.Type, from text: Substring) -> Part? {
        Data(base64URL: text).flatMap { StrictJSON.read(type, from: $0) }
    }
}
