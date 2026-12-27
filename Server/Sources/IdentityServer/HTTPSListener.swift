import Foundation
import Network

/// Offers the server over HTTPS. Each connection carries one request.
public final class HTTPSListener: Sendable {
    public enum Reach: Sendable { case thisMac, localNetwork }

    private static let known: Set = ["/authorize", "/token", "/keys"]

    private let server: IdentityServer
    private let listener: NWListener
    private let queue = DispatchQueue(label: "signet.server")
    private let patience: TimeInterval
    private let log: @Sendable (String) -> Void

    public init(
        server: IdentityServer, identity: TLSIdentity, port: UInt16, reach: Reach = .thisMac,
        patience: TimeInterval = 30, log: @escaping @Sendable (String) -> Void
    ) throws {
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, try identity.identity())
        sec_protocol_options_set_min_tls_protocol_version(tls.securityProtocolOptions, .TLSv13)
        let parameters = NWParameters(tls: tls)
        let port = NWEndpoint.Port(rawValue: port) ?? .any
        switch reach {
        case .thisMac:
            parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: port)
            listener = try NWListener(using: parameters)
        case .localNetwork:
            listener = try NWListener(using: parameters, on: port)
        }
        self.server = server
        self.patience = patience
        self.log = log
    }

    /// Starts listening and returns the port.
    public func start() async throws -> UInt16 {
        let (states, report) = AsyncStream.makeStream(of: NWListener.State.self)
        listener.stateUpdateHandler = { report.yield($0) }
        listener.newConnectionHandler = { [self] connection in
            connection.start(queue: queue)
            // A client that says nothing doesn't keep its connection for ever. The reference is weak because
            // after a failed handshake the socket closes only when nobody holds the connection any more.
            queue.asyncAfter(deadline: .now() + patience) { [weak connection] in connection?.cancel() }
            Task { await serve(connection) }
        }
        listener.start(queue: queue)
        for await state in states {
            switch state {
            case .ready: return listener.port?.rawValue ?? 0
            case .failed(let error), .waiting(let error): throw error
            case .cancelled: throw CancellationError()
            default: continue
            }
        }
        throw CancellationError()
    }

    public func stop() {
        listener.cancel()
    }

    private func serve(_ connection: NWConnection) async {
        defer { connection.cancel() }
        var reader = HTTPReader()
        while let bytes = try? await receive(from: connection) {
            switch reader.add(bytes) {
            case .needsMore:
                continue
            case .refused(let status):
                log("(unreadable) \(status)")
                await send(HTTPResponse(status: status), to: connection)
            case .done(let request):
                let response = await server.respond(to: request)
                // Never the query or the body: they hold codes and tokens. An unknown path could hold anything too.
                let method = ["GET", "POST"].contains(request.method) ? request.method : "(unknown method)"
                let path = Self.known.contains(request.path) ? request.path : "(unknown address)"
                log("\(method) \(path) \(response.status)")
                await send(response, to: connection)
            }
            return
        }
    }

    /// The next bytes, or nil when the client has nothing more to say.
    private func receive(from connection: NWConnection) async throws -> Data? {
        try await withCheckedThrowingContinuation { continuation in
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65_536) { data, _, _, error in
                if let data, !data.isEmpty {
                    continuation.resume(returning: data)
                } else if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: nil)
                }
            }
        }
    }

    private func send(_ response: HTTPResponse, to connection: NWConnection) async {
        var headers = response.headers
        headers["Content-Length"] = String(response.body.count)
        headers["Connection"] = "close"
        let lines = headers.sorted { $0.key < $1.key }.map { "\($0.key): \($0.value)\r\n" }.joined()
        let head = "HTTP/1.1 \(response.status) \(HTTPURLResponse.localizedString(forStatusCode: response.status))\r\n\(lines)\r\n"
        await withCheckedContinuation { continuation in
            connection.send(
                content: Data(head.utf8) + response.body, contentContext: .finalMessage, isComplete: true,
                completion: .contentProcessed { _ in continuation.resume() })
        }
    }
}
