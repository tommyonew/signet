import Foundation
import SignetData
import SignetDomain
import SignetKit

extension Drill {
    /// Ayu's phone is jailbroken. The library only says so, and the server refuses the sensitive action. An attacker who
    /// changes the app can also leave the report out, and that must not help. The signs are made up here, because the
    /// simulator has none of its own. Nobody can stop an app that sends a clean report from a jailbroken phone.
    static let changedPhone = Drill(
        id: "D6", title: "Runs with signs of a jailbreak, which are made up", weakness: "on a server that ignores the report",
        attacks: [
            Attack(name: "signs of a jailbreak", defence: "the server didn’t do the sensitive action") { version in
                await transfer(version) { device, _ in device.becomes(files: true, sandbox: true, libraries: true) }
            },
            Attack(name: "no report", defence: "to the server, that is the worst report") { version in
                await transfer(version) { _, post in await post.losesTheReport() }
            },
        ])

    @MainActor
    private static func transfer(_ version: Version, after change: (MadeUpDevice, Post) async -> Void) async -> Outcome {
        let settings = version == .real ? SignInSettings.testServer : .forgetfulServer
        let device = MadeUpDevice(), post = Post()
        let client = SignetClient(settings: settings, vault: Vault(settings: settings, store: ModelPhone()), device: device) { request in
            try await HTTPS.app.send(post.carries(request))
        }
        let session: Session
        do throws(SignInError) {
            session = try await client.signIn { page, _ in try await Visitor.ayu.signIn(on: page) }
            // The same user, phone and session, so that only the change can be the reason for a refusal.
            guard try await session.transfer(on: settings) else { return .unclear("the server didn't do it for a clean phone either") }
        } catch {
            return .unclear("Ayu couldn't sign in and use a clean phone: \(error)")
        }

        await change(device, post)
        do throws(SignInError) {
            return try await session.transfer(on: settings) ? .succeeded : .unclear("the server gave another answer")
        } catch .deviceRefused {
            return .refused
        } catch {
            return .unclear("stopped by something else: \(error)")
        }
    }
}

extension Session {
    /// Asks the test server for its sensitive action, and says whether it did it.
    func transfer(on settings: SignInSettings) async throws(SignInError) -> Bool {
        var request = URLRequest(url: try settings.address("transfer"))
        request.httpMethod = "POST"
        return try await send(request).status == 200
    }
}

/// The way from the library to the server, in an app that the attacker can change.
private actor Post {
    private var hasReport = true

    func losesTheReport() { hasReport = false }

    func carries(_ request: URLRequest) -> URLRequest {
        var request = request
        if !hasReport { request.setValue(nil, forHTTPHeaderField: DeviceReport.header) }
        return request
    }
}
