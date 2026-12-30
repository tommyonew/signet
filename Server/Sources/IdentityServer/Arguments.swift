import Foundation

/// What the server program was asked to do when it started.
public struct Arguments: Sendable, Equatable {
    public var port: UInt16 = 8443
    public var folder = "certs"
    public var reach = HTTPSListener.Reach.thisMac
    public var noticesReuse = true

    public static let usage = """
        usage: signet-server [--port <number>] [--certs <folder>] [--lan] [--accept-spent-tokens]
        --accept-spent-tokens switches a defence off. Only a drill needs that, for its control.
        """

    public init?(_ words: [String]) {
        var words = words[...]
        while let word = words.popFirst() {
            switch word {
            case "--lan":
                reach = .localNetwork
            case "--accept-spent-tokens":
                noticesReuse = false
            case "--port":
                guard let number = words.popFirst().flatMap({ UInt16($0) }), number > 0 else { return nil }
                port = number
            case "--certs":
                guard let folder = words.popFirst() else { return nil }
                self.folder = folder
            default:
                return nil
            }
        }
    }
}
