import Foundation
import Network
import Security
import Synchronization
import Testing
import IdentityServer

/// The files that `make setup` makes.
enum Certificates {
    static let folder = URL(filePath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appending(path: "certs")

    static func read(_ name: String) throws -> Data {
        let text = try String(contentsOf: folder.appending(path: name), encoding: .utf8)
        let lines = text.split(separator: "\n").filter { !$0.hasPrefix("-----") }
        return try present(Data(base64Encoded: lines.joined()))
    }
}

/// Trusts the test authority and nothing else. Without an authority it leaves the decision to the Mac.
final class Truster: NSObject, URLSessionDelegate, Sendable {
    let authority: Data?

    init(authority: Data?) { self.authority = authority }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge) async
        -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        guard let authority, let trust = challenge.protectionSpace.serverTrust,
              let certificate = SecCertificateCreateWithData(nil, authority as CFData) else {
            return (.performDefaultHandling, nil)
        }
        SecTrustSetAnchorCertificates(trust, [certificate] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        return SecTrustEvaluateWithError(trust, nil)
            ? (.useCredential, URLCredential(trust: trust)) : (.cancelAuthenticationChallenge, nil)
    }
}

@Suite("The server over HTTPS")
struct HTTPSTests {
    private func session(trusting authority: Data?, newestTLS: tls_protocol_version_t = .TLSv13) -> URLSession {
        let settings = URLSessionConfiguration.ephemeral
        settings.tlsMaximumSupportedProtocolVersion = newestTLS
        settings.timeoutIntervalForRequest = 5
        return URLSession(configuration: settings, delegate: Truster(authority: authority), delegateQueue: nil)
    }

    /// Asks one question. The answer comes back as its status, because a failed check would print all its headers.
    private func ask(_ session: URLSession, _ question: URLRequest) async throws -> (body: Data, status: Int?) {
        let (body, answer) = try await session.data(for: question)
        return (body, (answer as? HTTPURLResponse)?.statusCode)
    }

    private func address(_ port: UInt16, _ path: String, scheme: String = "https") throws -> URL {
        try #require(URL(string: "\(scheme)://localhost:\(port)\(path)"))
    }

    /// The addresses this process listens on for a port, as macOS reports them.
    private func listening(on port: UInt16) throws -> [String] {
        let tool = Process(), pipe = Pipe()
        tool.executableURL = URL(filePath: "/usr/sbin/lsof")
        tool.arguments = ["-nP", "-a", "-p", "\(getpid())", "-iTCP:\(port)", "-sTCP:LISTEN", "-Fn"]
        tool.standardOutput = pipe
        try tool.run()
        let text = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        tool.waitUntilExit()
        return text.split(separator: "\n").filter { $0.hasPrefix("n") }.map { String($0.dropFirst()) }
    }

    @Test("answers a client that trusts the test authority, and writes no secret in its log")
    func trusted() async throws {
        let lines = Mutex<[String]>([])
        let listener = try HTTPSListener(
            server: IdentityServer(), identity: TLSIdentity(folder: Certificates.folder), port: 0,
            log: { line in lines.withLock { $0.append(line) } })
        let port = try await listener.start()
        defer { listener.stop() }
        let session = session(trusting: try Certificates.read("ca.pem"))

        let (body, keys) = try await ask(session, URLRequest(url: address(port, "/keys")))
        #expect(keys == 200)
        let hasTheKey = String(decoding: body, as: UTF8.self).contains("ES256")
        #expect(hasTheKey)

        var question = URLRequest(url: try address(port, "/token"))
        question.httpMethod = "POST"
        question.httpBody = Data("grant_type=authorization_code&code=secret-code&code_verifier=secret-verifier".utf8)
        let (_, token) = try await ask(session, question)
        #expect(token == 400)

        let (_, page) = try await ask(session, URLRequest(url: address(port, "/authorize?state=secret-state")))
        #expect(page == 400)
        let (_, other) = try await ask(session, URLRequest(url: address(port, "/secret-path")))
        #expect(other == 404)

        #expect(lines.withLock { $0 } == ["GET /keys 200", "POST /token 400", "GET /authorize 400", "GET (unknown address) 404"])
    }

    @Test("is refused by a client that doesn’t trust the test authority")
    func untrusted() async throws {
        let listener = try HTTPSListener(
            server: IdentityServer(), identity: TLSIdentity(folder: Certificates.folder), port: 0, log: { _ in })
        let port = try await listener.start()
        defer { listener.stop() }

        let error = await #expect(throws: URLError.self) {
            _ = try await session(trusting: nil).data(from: address(port, "/keys"))
        }
        #expect(error?.code == .serverCertificateUntrusted)
    }

    @Test("refuses TLS 1.2")
    func oldTLS() async throws {
        let listener = try HTTPSListener(
            server: IdentityServer(), identity: TLSIdentity(folder: Certificates.folder), port: 0, log: { _ in })
        let port = try await listener.start()
        defer { listener.stop() }
        let authority = try Certificates.read("ca.pem")

        await #expect(throws: URLError.self) {
            _ = try await session(trusting: authority, newestTLS: .TLSv12).data(from: address(port, "/keys"))
        }
        // The control: the same client gets an answer with TLS 1.3.
        let (_, answer) = try await ask(session(trusting: authority), URLRequest(url: address(port, "/keys")))
        #expect(answer == 200)
    }

    @Test("hangs up on a client that says nothing")
    func silent() async throws {
        let listener = try HTTPSListener(
            server: IdentityServer(), identity: TLSIdentity(folder: Certificates.folder), port: 0,
            patience: 0.3, log: { _ in })
        let port = try await listener.start()
        defer { listener.stop() }

        let client = NWConnection(host: "127.0.0.1", port: try #require(NWEndpoint.Port(rawValue: port)), using: .tcp)
        client.start(queue: .global())
        // If the server never hangs up, the client does after five seconds, and the check below fails.
        let helper = Task { try await Task.sleep(for: .seconds(5)); client.cancel() }
        defer { helper.cancel(); client.cancel() }
        let start = ContinuousClock.now
        await withCheckedContinuation { continuation in
            client.receive(minimumIncompleteLength: 1, maximumLength: 1) { _, _, _, _ in continuation.resume() }
        }
        #expect((.milliseconds(200)...(.seconds(4))).contains(start.duration(to: .now)))
    }

    @Test("hangs up at once on a client that doesn’t use TLS")
    func plain() async throws {
        let listener = try HTTPSListener(
            server: IdentityServer(), identity: TLSIdentity(folder: Certificates.folder), port: 0, log: { _ in })
        let port = try await listener.start()
        defer { listener.stop() }

        let error = await #expect(throws: URLError.self) {
            _ = try await session(trusting: nil).data(from: address(port, "/keys", scheme: "http"))
        }
        #expect(error?.code == .networkConnectionLost)
    }

    @Test("listens on 127.0.0.1 only, unless the flag opens it")
    func reach() async throws {
        let identity = try TLSIdentity(folder: Certificates.folder)
        let near = try HTTPSListener(server: IdentityServer(), identity: identity, port: 0, log: { _ in })
        let nearPort = try await near.start()
        defer { near.stop() }
        #expect(try listening(on: nearPort) == ["127.0.0.1:\(nearPort)"])

        // The control: the same question about an open server shows every address.
        let open = try HTTPSListener(server: IdentityServer(), identity: identity, port: 0, reach: .localNetwork, log: { _ in })
        let openPort = try await open.start()
        defer { open.stop() }
        let addresses = try listening(on: openPort)
        #expect(!addresses.isEmpty && addresses.allSatisfy { $0 == "*:\(openPort)" })
    }

    @Test("says so when the port is taken")
    func taken() async throws {
        let identity = try TLSIdentity(folder: Certificates.folder)
        let first = try HTTPSListener(server: IdentityServer(), identity: identity, port: 0, log: { _ in })
        let port = try await first.start()
        defer { first.stop() }
        let second = try HTTPSListener(server: IdentityServer(), identity: identity, port: port, log: { _ in })
        defer { second.stop() }
        await #expect(throws: (any Error).self) { _ = try await second.start() }
    }

    @Test("names the missing file when there is no certificate")
    func missing() {
        // What a closure returns is printed when nothing is thrown, and an identity holds its passphrase.
        let error = #expect(throws: TLSIdentity.Problem.self) { _ = try TLSIdentity(folder: URL(filePath: "/nowhere")) }
        #expect(error?.description.contains("make setup") == true)
    }
}
