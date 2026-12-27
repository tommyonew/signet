import Foundation

/// What the server program was asked to do when it started.
public struct Arguments: Sendable, Equatable {
    public var port: UInt16 = 8443
    public var folder = "certs"
    public var reach = HTTPSListener.Reach.thisMac

    public static let usage = "usage: signet-server [--port <number>] [--certs <folder>] [--lan]"

    public init?(_ words: [String]) { nil }
}
