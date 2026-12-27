import Foundation

/// Offers the server over HTTPS.
public final class HTTPSListener: Sendable {
    public enum Reach: Sendable { case thisMac, localNetwork }

    public init(
        server: IdentityServer, identity: TLSIdentity, port: UInt16, reach: Reach = .thisMac,
        log: @escaping @Sendable (String) -> Void
    ) throws {}

    /// Starts listening and returns the port.
    public func start() async throws -> UInt16 { 0 }

    public func stop() {}
}
