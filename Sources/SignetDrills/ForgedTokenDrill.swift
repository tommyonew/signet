import CryptoKit
import Foundation
import SignetData
import SignetDomain
import SignetKit

extension SignInSettings {
    /// Another app of the same test server.
    static let neighbour = SignInSettings(
        issuer: testServer.issuer, clientID: "signet-neighbour", callback: "io.github.tommyonew.neighbour:/callback",
        pins: testServer.pins)
}

extension Drill {
    /// Ayu signs in, and the attacker swaps the ID token for one that names Bima. If the app took it, anybody could
    /// sign in as anybody.
    static let forgedToken = Drill(
        id: "D2", title: "Sends a forged ID token", weakness: "without the checks of the ID token",
        attacks: [
            Attack(name: "unsigned", defence: "it has no signature") { version in
                await ForgedToken.make(version) { token, _ in
                    try token.naming(Visitor.bima.name).with(algorithm: "none").signed { _ in Data() }
                }
            },
            Attack(name: "signed by another key", defence: "the server doesn’t publish that key") { version in
                await ForgedToken.make(version) { token, _ in
                    try token.naming(Visitor.bima.name).signed { try P256.Signing.PrivateKey().signature(for: $0).rawRepresentation }
                }
            },
            Attack(name: "meant for another app", defence: "it names that app") { version in
                await ForgedToken.make(version) { _, nonce in
                    // The server signs this one itself, for its other app.
                    let attempt = try SignInAttempt(
                        settings: .neighbour, values: SignInValues(state: "any", nonce: nonce, proof: SignInValues().proof))
                    let code = try await attempt.code(from: Visitor.bima.signIn(on: attempt.page))
                    let tokens = try await TokenRequest(settings: .neighbour, send: HTTPS.app.send)
                        .tokens(for: code, proof: attempt.values.proof)
                    return try ForgedToken(tokens.id)
                }
            },
        ])
}

/// The weakened version: it takes the user's name from the token and checks nothing.
private struct TrustingReader: IDTokenReader {
    private struct Claims: Decodable { let sub: String }

    func user(in token: String, nonce: String?) throws(SignInError) -> String {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let json = Data(base64URL: parts[1]), let claims = try? JSONDecoder().decode(Claims.self, from: json)
        else { throw .unreadableAnswer }
        return claims.sub
    }
}

/// An ID token in the hands of an attacker.
private struct ForgedToken: Sendable {
    typealias Forge = @Sendable (_ honest: ForgedToken, _ nonce: String) async throws -> ForgedToken

    private(set) var text: String

    init(_ text: String) throws {
        guard text.split(separator: ".", omittingEmptySubsequences: false).count == 3 else { throw TokenAnswer.Unreadable() }
        self.text = text
    }

    private func changed(_ part: Int, _ name: String, to value: String) throws -> ForgedToken {
        var parts = text.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard let json = Data(base64URL: parts[part]) else { throw TokenAnswer.Unreadable() }
        parts[part] = try TokenAnswer.edit(json) { $0[name] = value }.base64URL
        return try ForgedToken(parts.joined(separator: "."))
    }

    func with(algorithm: String) throws -> ForgedToken { try changed(0, "alg", to: algorithm) }
    func naming(_ user: String) throws -> ForgedToken { try changed(1, "sub", to: user) }

    func signed(_ sign: (Data) throws -> Data) throws -> ForgedToken {
        let signed = text.split(separator: ".", omittingEmptySubsequences: false).prefix(2).joined(separator: ".")
        return try ForgedToken("\(signed).\(sign(Data(signed.utf8)).base64URL)")
    }

    /// Signs Ayu in twice through the attacker: once with the honest token, which must work, and once with the forged
    /// one. So nothing but the forgery can be the reason for a refusal. A refused token must also leave nothing on the phone.
    @MainActor
    static func make(_ version: Drill.Version, forge: @escaping Forge) async -> Drill.Outcome {
        let honestPhone = ModelPhone(), phone = ModelPhone()
        do throws(SignInError) {
            guard try await user(version, phone: honestPhone, forge: { honest, _ in honest }) == Visitor.ayu.name else {
                return .unclear("the honest token names somebody else")
            }
        } catch {
            return .unclear("the honest token was refused too: \(error)")
        }
        guard await honestPhone.contents.count == 1 else { return .unclear("the honest sign-in was not kept") }
        do throws(SignInError) {
            let user = try await user(version, phone: phone, forge: forge)
            guard await phone.contents.count == 1 else { return .unclear("the forged sign-in was not kept") }
            return user == Visitor.bima.name ? .succeeded : .unclear("the forged token was not used")
        } catch .untrustedIDToken {
            return await phone.contents.isEmpty ? .refused : .unclear("refused, but something was stored")
        } catch {
            return .unclear("stopped by something else: \(error)")
        }
    }

    @MainActor
    private static func user(_ version: Drill.Version, phone: ModelPhone, forge: @escaping Forge) async throws(SignInError) -> String {
        // The attacker has read the nonce in the address of the page.
        let values = SignInValues()
        let send = TokenAnswer.changed { answer in
            struct Answer: Decodable { let id_token: String }
            let honest = try ForgedToken(JSONDecoder().decode(Answer.self, from: answer).id_token)
            let forged = try await forge(honest, values.nonce)
            return try TokenAnswer.edit(answer) { $0["id_token"] = forged.text }
        }
        let vault = Vault(settings: .testServer, store: phone)
        let client = switch version {
        case .real: SignetClient(settings: .testServer, newValues: { values }, vault: vault, send: send)
        case .weakened: SignetClient(settings: .testServer, newValues: { values }, reader: TrustingReader(), vault: vault, send: send)
        }
        return try await client.signIn { page, _ in try await Visitor.ayu.signIn(on: page) }.user
    }
}
