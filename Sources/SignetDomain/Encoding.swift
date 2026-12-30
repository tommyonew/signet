import CryptoKit
import Foundation

extension Data {
    /// Base64 with the URL alphabet and no padding, as RFC 7636 asks.
    package var base64URL: String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Reads what `base64URL` writes. Anything else gives nil, also the usual alphabet and padding.
    package init?(base64URL text: some StringProtocol) {
        guard !text.contains(where: { "+/=".contains($0) }) else { return nil }
        let plain = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        self.init(base64Encoded: plain + String(repeating: "=", count: (4 - plain.utf8.count % 4) % 4))
    }
}

extension String {
    /// Whether both texts hold the same characters. `==` also accepts another spelling of the same letter, such as an
    /// `é` made of two characters, and the standards don't.
    package func isExactly(_ other: String) -> Bool { utf8.elementsEqual(other.utf8) }
}

enum Random {
    /// 256 bits from the system's random source, as 43 characters that fit into an address.
    static func text() -> String {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }.base64URL
    }
}

/// The form encoding that OAuth uses in addresses and in requests.
package enum Form {
    private static let plain = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")

    package static func write(_ fields: KeyValuePairs<String, String>) -> String {
        fields.map { "\($0.key)=\($0.value.addingPercentEncoding(withAllowedCharacters: plain) ?? "")" }.joined(separator: "&")
    }

    /// Reads `a=1&b=2`. A name without a value counts as missing, as RFC 6749 asks. The answer is nil if a name
    /// appears twice, which it forbids, or if the text is broken.
    static func read(_ text: String) -> [String: String]? {
        var fields: [String: String] = [:]
        for pair in text.split(separator: "&") {
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let name = unescape(parts[0]), let value = unescape(parts.count == 2 ? parts[1] : ""),
                  fields.updateValue(value, forKey: name) == nil else { return nil }
        }
        return fields.filter { !$0.value.isEmpty }
    }

    private static func unescape(_ text: Substring) -> String? {
        text.replacingOccurrences(of: "+", with: " ").removingPercentEncoding
    }
}
