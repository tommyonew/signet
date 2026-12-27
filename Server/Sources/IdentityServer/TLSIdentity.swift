import Foundation
import Security

/// The server's certificate and key, held in memory only.
public struct TLSIdentity: Sendable {
    public struct Problem: Error, CustomStringConvertible {
        public let description: String
    }

    public init(folder: URL) throws {
        throw Problem(description: "Not written yet")
    }
}
