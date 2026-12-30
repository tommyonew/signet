import CryptoKit
import Foundation
import Security

/// The fingerprint of a server's key: the SHA-256 of the public key with its DER header, in Base64. RFC 7469 describes
/// the same form, in section 2.4.
package enum Pin {
    /// What stands in front of the 65 bytes of a P-256 key in DER, after RFC 5480. Apple's own form of a key leaves it out.
    private static let p256Header = Data([
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ])

    /// Nil if it isn't a P-256 key. This library knows no other kind, so a server with one is refused.
    package static func value(of key: SecKey) -> String? {
        guard let point = SecKeyCopyExternalRepresentation(key, nil) as Data?, point.count == 65, point.first == 4 else { return nil }
        return Data(SHA256.hash(data: p256Header + point)).base64EncodedString()
    }

    /// Whether a text can be a pin at all. One that can't would never match, and nobody would know why.
    static func isOne(_ text: String) -> Bool {
        guard let hash = Data(base64Encoded: text) else { return false }
        return hash.count == SHA256.byteCount && hash.base64EncodedString().isExactly(text)
    }
}
