import Foundation
import IdentityServer

setvbuf(stdout, nil, _IOLBF, 0)

func stop(_ problem: String) -> Never {
    FileHandle.standardError.write(Data("signet-server: \(problem)\n".utf8))
    exit(1)
}

guard let arguments = Arguments(Array(CommandLine.arguments.dropFirst())) else { stop(Arguments.usage) }

do {
    let identity = try TLSIdentity(folder: URL(filePath: arguments.folder))
    let settings = Settings(issuer: "https://localhost:\(arguments.port)", noticesReuse: arguments.noticesReuse)
    let listener = try HTTPSListener(
        server: IdentityServer(settings: settings), identity: identity,
        port: arguments.port, reach: arguments.reach, log: { print($0) })
    let port = try await listener.start()
    print("Listening on https://localhost:\(port), \(arguments.reach == .thisMac ? "on this Mac only" : "OPEN TO THE LOCAL NETWORK")\(arguments.noticesReuse ? "" : ", WITHOUT A DEFENCE")")
    while true { try await Task.sleep(for: .seconds(3600)) }
} catch {
    stop("\(error)")
}
