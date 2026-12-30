import Foundation

/// What the server program was asked to do when it started.
public struct Arguments: Sendable, Equatable {
    public var port: UInt16 = 8443
    public var folder = "certs"
    public var reach = HTTPSListener.Reach.thisMac
    public var noticesReuse = true
    public var readsReports = true
    /// Where the same server also answers with a certificate that the app has no pin for. Only a drill needs that.
    public var impostorPort: UInt16?

    public static let usage = """
        usage: signet-server [--port <number>] [--certs <folder>] [--lan] [--impostor-port <number>]
                             [--accept-spent-tokens] [--ignore-device-reports]
        The last two switch a defence off. Only a drill needs that, for its control.
        --impostor-port opens a second port, with a certificate that the app doesn't know. Only a drill needs that.
        """

    public init?(_ words: [String]) {
        var words = words[...]
        while let word = words.popFirst() {
            switch word {
            case "--lan":
                reach = .localNetwork
            case "--accept-spent-tokens":
                noticesReuse = false
            case "--ignore-device-reports":
                readsReports = false
            case "--port":
                guard let number = words.popFirst().flatMap({ UInt16($0) }), number > 0 else { return nil }
                port = number
            case "--impostor-port":
                guard let number = words.popFirst().flatMap({ UInt16($0) }), number > 0 else { return nil }
                impostorPort = number
            case "--certs":
                guard let folder = words.popFirst() else { return nil }
                self.folder = folder
            default:
                return nil
            }
        }
        guard impostorPort != port else { return nil }
    }
}
