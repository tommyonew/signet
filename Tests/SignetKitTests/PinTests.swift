import Foundation
import Security
import SignetData
import SignetDomain
import SignetDrills
import SignetKit
import Testing

/// The certificates that `make setup` makes. One authority signed all of them.
private enum Certificates {
    enum Name: String { case inUse = "server", backup = "next", other = "other" }

    private static let folder = URL(filePath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appending(path: "certs")

    /// The pins of the first two, as OpenSSL worked them out. So a mistake in the library's own way would show.
    static func pins() throws -> Set<String> {
        Set(try String(contentsOf: folder.appending(path: "pins"), encoding: .utf8).split(separator: "\n").map(String.init))
    }

    private static func read(_ name: String) throws -> SecCertificate {
        let text = try String(contentsOf: folder.appending(path: "\(name).pem"), encoding: .utf8)
        let data = try #require(Data(base64Encoded: text.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()))
        return try #require(SecCertificateCreateWithData(nil, data as CFData))
    }

    /// What the system hands to the app when a server shows this certificate.
    static func trust(_ name: Name, host: String = "localhost", isAuthorityTrusted: Bool = true) throws -> SecTrust {
        var made: SecTrust?
        SecTrustCreateWithCertificates(try read(name.rawValue), SecPolicyCreateSSL(true, host as CFString), &made)
        let trust = try #require(made)
        SecTrustSetNetworkFetchAllowed(trust, false)
        if isAuthorityTrusted { SecTrustSetAnchorCertificates(trust, [try read("ca")] as CFArray) }
        return trust
    }
}

/// Refuses everybody. A test can see when nobody holds it any more.
private final class Nobody: ServerCheck {
    func accepts(_ trust: SecTrust) -> Bool { false }
}

@Suite("The server’s key")
struct PinTests {
    @Test("is refused if the app doesn’t know it, although the phone trusts its certificate")
    func otherKey() throws {
        let isAccepted = try PinCheck(pins: Certificates.pins()).accepts(Certificates.trust(.other))
        #expect(!isAccepted)
        // The control: only the pin stops it.
        let isTrusted = try AnyTrustedKey().accepts(Certificates.trust(.other))
        #expect(isTrusted)
    }

    @Test("is accepted if it is the one in use or the backup", arguments: ["server", "next"])
    func knownKey(name: String) throws {
        let name = try #require(Certificates.Name(rawValue: name))
        let isAccepted = try PinCheck(pins: Certificates.pins()).accepts(Certificates.trust(name))
        #expect(isAccepted)
    }

    /// The pin can only refuse more than the system does.
    @Test("isn’t enough without a certificate that the phone trusts")
    func untrusted() throws {
        let check = try PinCheck(pins: Certificates.pins())
        let withoutAuthority = try check.accepts(Certificates.trust(.inUse, isAuthorityTrusted: false))
        #expect(!withoutAuthority)
        let withAnotherName = try check.accepts(Certificates.trust(.inUse, host: "example.com"))
        #expect(!withAnotherName)
    }

    @Test("has no pin if it isn’t a P-256 key")
    func otherKind() throws {
        for (kind, size) in [(kSecAttrKeyTypeRSA, 2048), (kSecAttrKeyTypeECSECPrimeRandom, 384)] {
            let key = try #require(SecKeyCreateRandomKey([kSecAttrKeyType: kind, kSecAttrKeySizeInBits: size] as CFDictionary, nil))
            let hasPin = try Pin.value(of: #require(SecKeyCopyPublicKey(key))) != nil
            #expect(!hasPin)
        }
    }

    private static let first = Data(repeating: 1, count: 32).base64EncodedString()

    @Test("must be known twice before the app signs anybody in, and each pin must be one", arguments: [
        [], [first], [first, ""], [first, "a pin"], [first, Data(repeating: 2, count: 31).base64EncodedString()],
        [first, String(Data(repeating: 2, count: 32).base64EncodedString().dropLast())],
        // The same bytes as a good one, but written with a last character that no server and no OpenSSL would write.
        [first, String(Data(repeating: 2, count: 32).base64EncodedString().dropLast(2)) + "J="],
    ] as [Set<String>])
    func settings(pins: Set<String>) throws {
        var settings = SignInSettings.test
        settings.pins = pins
        #expect(throws: SignInError.unusableSettings) { _ = try settings.address("token") }
        // The control: two good ones.
        settings.pins = [Self.first, Data(repeating: 2, count: 32).base64EncodedString()]
        _ = try settings.address("token")
    }

    /// The system holds a network session until somebody ends it.
    @Test("is checked by something that goes away with its client")
    func gone() async throws {
        weak var check: Nobody?
        do {
            let made = Nobody()
            check = made
            _ = HTTPS(check: made)
        }
        for _ in 0..<500 where check != nil { try await Task.sleep(for: .milliseconds(10)) }
        let isGone = check == nil
        #expect(isGone)
    }

    @Test("ends the request with a reason of its own", arguments: [
        .cancelled, .serverCertificateUntrusted, .serverCertificateHasBadDate, .serverCertificateNotYetValid, .serverCertificateHasUnknownRoot,
    ] as [URLError.Code])
    func reason(code: URLError.Code) async throws {
        let request = TokenRequest(settings: .test) { _ in throw URLError(code) }
        await #expect(throws: SignInError.untrustedServer) { _ = try await request.tokens(refreshing: "refresh-1") }
    }
}
