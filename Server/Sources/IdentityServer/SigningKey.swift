import CryptoKit
import Foundation

/// The key that signs ID tokens. It is made when the server starts and never written to a file.
struct SigningKey: Sendable {
    struct Claims: Encodable {
        var iss: String
        var sub: String
        var aud: String
        /// Missing in the ID token of a refresh, as OpenID Connect Core 1.0 advises in section 12.2.
        var nonce: String?
        var iat: Int
        var exp: Int
    }

    private struct Header: Encodable {
        var alg = "ES256"
        var kid: String
        var typ = "JWT"
    }

    /// The public half, in the form of RFC 7517.
    struct PublicForm: Encodable {
        var kty = "EC"
        var crv = "P-256"
        var alg = "ES256"
        var use = "sig"
        var kid: String
        var x: String
        var y: String
    }

    private let key = P256.Signing.PrivateKey()
    let publicForm: PublicForm

    init() {
        let point = key.publicKey.rawRepresentation
        let x = point.prefix(32).base64URL, y = point.suffix(32).base64URL
        // The key's id is its thumbprint, as RFC 7638 describes.
        let thumbprint = SHA256.hash(data: Data(#"{"crv":"P-256","kty":"EC","x":"\#(x)","y":"\#(y)"}"#.utf8))
        publicForm = PublicForm(kid: Data(thumbprint).base64URL, x: x, y: y)
    }

    func token(for claims: Claims) throws -> String {
        let header = try JSONEncoder().encode(Header(kid: publicForm.kid)).base64URL
        let signed = try "\(header).\(JSONEncoder().encode(claims).base64URL)"
        return try "\(signed).\(key.signature(for: Data(signed.utf8)).rawRepresentation.base64URL)"
    }
}
