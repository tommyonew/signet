import Foundation
import Testing
import IdentityServer

/// A second app of the same server. Its tokens are real, but they are not meant for the first app.
@Suite("Two apps")
struct AppsTests {
    private static let neighbour = [
        "client_id": "signet-neighbour", "redirect_uri": "io.github.tommyonew.neighbour:/callback",
    ] as [String: String?]

    private func code(of app: TestApp) async throws -> String {
        let answer = try await app.signIn(on: app.openPage(changing: Self.neighbour))
        let address = answer.headers["Location"] ?? ""
        let isTheNeighbour = address.hasPrefix("io.github.tommyonew.neighbour:/callback?")
        #expect(isTheNeighbour)
        return try present(URLComponents(string: address)?.queryItems?.first { $0.name == "code" }?.value)
    }

    @Test("get tokens that are meant for one of them only")
    func audience() async throws {
        let app = TestApp()
        let answer = try await app.redeem(code(of: app), changing: Self.neighbour)
        #expect(answer.status == 200)
        let parts = (try json(answer)["id_token"] as? String ?? "").split(separator: "."), count = parts.count
        try #require(count == 3)
        let claims = try present(JSONSerialization.jsonObject(with: decoded(parts[1]) ?? Data()) as? [String: Any])
        let audience = claims["aud"] as? String
        #expect(audience == "signet-neighbour")
    }

    @Test("can’t use each other’s codes")
    func otherCode() async throws {
        let app = TestApp()
        let taken = try await app.redeem(code(of: app))
        #expect(taken.status == 400)
        let error = try json(taken)["error"] as? String
        #expect(error == "invalid_grant")
        let takenBack = try await app.redeem(app.code(), changing: Self.neighbour)
        #expect(takenBack.status == 400)
    }

    @Test("can’t use each other’s addresses", arguments: ["client_id", "redirect_uri"])
    func otherAddress(name: String) async throws {
        let app = TestApp()
        let page = await app.openPage(changing: Self.neighbour.filter { $0.key == name })
        #expect(page.status == 400)
        #expect(!page.leavesThePage)
        let answer = try await app.redeem(code(of: app), changing: Self.neighbour.filter { $0.key == name })
        #expect(answer.status == 400)
    }

    @Test("both hear about a wrong question at their own address")
    func refusal() async {
        let page = await TestApp().openPage(changing: Self.neighbour.merging(["nonce": nil]) { $1 })
        let isTheNeighbour = page.headers["Location"]?.hasPrefix("io.github.tommyonew.neighbour:/callback?error=invalid_request") == true
        #expect(isTheNeighbour)
    }
}
