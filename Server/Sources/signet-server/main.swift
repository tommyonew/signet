import Foundation
import IdentityServer

setvbuf(stdout, nil, _IOLBF, 0)

func stop(_ problem: String) -> Never {
    FileHandle.standardError.write(Data("signet-server: \(problem)\n".utf8))
    exit(1)
}

guard let arguments = Arguments(Array(CommandLine.arguments.dropFirst())) else { stop(Arguments.usage) }

do {
    let folder = URL(filePath: arguments.folder), identity = try TLSIdentity(folder: folder)
    let settings = Settings(issuer: "https://localhost:\(arguments.port)", noticesReuse: arguments.noticesReuse, readsReports: arguments.readsReports)
    let server = IdentityServer(settings: settings)
    if let impostorPort = arguments.impostorPort {
        // The same server, so a token that was sent here is spent there too. That is how the drill sees whether one was sent.
        let impostor = try HTTPSListener(
            server: server, identity: TLSIdentity(folder: folder, name: .other), port: impostorPort, log: { print("impostor: \($0)") })
        print("An impostor answers on https://localhost:\(try await impostor.start())")
    }
    let listener = try HTTPSListener(
        server: server, identity: identity,
        port: arguments.port, reach: arguments.reach, log: { print($0) })
    let port = try await listener.start()
    print("Listening on https://localhost:\(port), \(arguments.reach == .thisMac ? "on this Mac only" : "OPEN TO THE LOCAL NETWORK")\(arguments.noticesReuse && arguments.readsReports ? "" : ", WITHOUT A DEFENCE")")
    while true { try await Task.sleep(for: .seconds(3600)) }
} catch {
    stop("\(error)")
}
