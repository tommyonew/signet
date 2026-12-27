import CryptoKit
import Foundation
import Testing
import IdentityServer

@Suite("The ID token")
struct IDTokenTests {
    private func publicKey(of server: IdentityServer) async throws -> (id: String, key: P256.Signing.PublicKey) {
        let answer = await server.respond(to: HTTPRequest(method: "GET", path: "/keys"))
        #expect(answer.status == 200)
        let keys = try present(json(answer)["keys"] as? [[String: String]]), count = keys.count
        try #require(count == 1)
        let key = keys[0]
        let kind = ["kty", "crv", "alg", "use"].map { key[$0] ?? "missing" }
        #expect(kind == ["EC", "P-256", "ES256", "sig"])
        let showsThePrivatePart = key["d"] != nil
        #expect(!showsThePrivatePart)
        let x = try present(decoded(key["x"] ?? "")), y = try present(decoded(key["y"] ?? ""))
        return (try present(key["kid"]), try P256.Signing.PublicKey(rawRepresentation: x + y))
    }

    @Test("is signed by the published key and says who signed in, where and when")
    func claims() async throws {
        let app = TestApp()
        let token = try await json(app.redeem(app.code()))["id_token"] as? String
        let parts = (token ?? "").split(separator: ".", omittingEmptySubsequences: false)
        let count = parts.count
        try #require(count == 3)

        let (id, key) = try await publicKey(of: app.server)
        let header = try present(JSONSerialization.jsonObject(with: decoded(parts[0]) ?? Data()) as? [String: String])
        let isTheHeader = header == ["alg": "ES256", "kid": id, "typ": "JWT"]
        #expect(isTheHeader)

        let signature = try P256.Signing.ECDSASignature(rawRepresentation: decoded(parts[2]) ?? Data())
        let isSigned = key.isValidSignature(signature, for: Data("\(parts[0]).\(parts[1])".utf8))
        let isSignedWhenChanged = key.isValidSignature(signature, for: Data("\(parts[0]).\(parts[1])x".utf8))
        #expect(isSigned && !isSignedWhenChanged)

        let claims = try present(JSONSerialization.jsonObject(with: decoded(parts[1]) ?? Data()) as? [String: Any])
        let expected = ["iss": "https://localhost:8443", "aud": "signet-demo", "sub": "ayu", "nonce": "nonce-1"]
        let wrong = expected.filter { claims[$0.key] as? String != $0.value }.keys.sorted()
        #expect(wrong.isEmpty)
        let times = ["iat", "exp"].map { claims[$0] as? Int ?? 0 }
        #expect(times == [1_800_000_000, 1_800_000_300])
    }

    @Test("is signed by a new key in every server")
    func newKey() async throws {
        let first = try await publicKey(of: TestApp().server), second = try await publicKey(of: TestApp().server)
        let hasNewName = first.id != second.id
        let isNew = first.key.rawRepresentation != second.key.rawRepresentation
        #expect(hasNewName && isNew)
    }

    @Test("comes with tokens that are never the same twice")
    func randomTokens() async throws {
        let app = TestApp()
        var seen = Set<String>()
        for _ in 0..<20 {
            let answer = try await json(app.redeem(app.code()))
            for name in ["access_token", "refresh_token"] {
                let token = answer[name] as? String ?? "", size = decoded(token)?.count
                #expect(size == 32)
                seen.insert(token)
            }
        }
        let different = seen.count
        #expect(different == 40)
    }
}
