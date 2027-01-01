import Foundation
import SignetData
import SignetDomain
import SignetKit

extension Drill {
    /// Somebody attaches a debugger to the running app and can read its memory, with the tokens in it. The server ends the
    /// session as soon as it hears of that. `scripts/drill` attaches a real debugger, and the library reads the real sign.
    static let debugger = Drill(
        id: "D7", title: "Attaches a debugger to the release build", weakness: "on a server that ignores the report",
        attacks: [Attack(name: "a debugger", defence: "the server ended the session and wants a new sign-in", make: attach)])

    @MainActor
    private static func attach(_ version: Version) async -> Outcome {
        let settings = version == .real ? SignInSettings.testServer : .forgetfulServer
        let phone = ModelPhone()
        // As every app gets it, with the signs of this device.
        let client = SignetClient(settings: settings, vault: Vault(settings: settings, store: phone), send: HTTPS.app.send)
        let session: Session, read: Tokens
        do throws(SignInError) {
            session = try await client.signIn { page, _ in try await Visitor.ayu.signIn(on: page) }
            // What somebody in the debugger could read.
            read = await session.tokens
            if version == .real {
                guard !client.device.hasDebugger else { return .unclear("a debugger was there from the start") }
                guard try await session.transfer(on: settings) else { return .unclear("the server didn't do it without a debugger either") }
            }
        } catch {
            return .unclear("Ayu couldn't sign in and use the app without a debugger: \(error)")
        }
        guard await debuggerComes(to: client) else { return .unclear("no debugger came, or the library doesn't see it") }

        do throws(SignInError) {
            return try await session.transfer(on: settings) ? .succeeded : .unclear("the server gave another answer")
        } catch .newSignInNeeded {
        } catch {
            return .unclear("stopped by something else: \(error)")
        }

        // The tokens that were read must be worthless on the server too, or the app would only have locked out its own user.
        // The server ends all of a session at once, so one of them is enough. The thief has no app, so this goes without one.
        do throws(SignInError) {
            _ = try await TokenRequest(settings: settings, send: HTTPS.outsideTheApp.send).tokens(refreshing: read.refresh)
            return .unclear("the refresh token that was read still works")
        } catch .sessionEnded {
        } catch {
            return .unclear("the refresh token that was read was stopped by something else: \(error)")
        }
        guard await phone.contents.isEmpty else { return .unclear("the phone still keeps a token of the ended session") }
        do throws(SignInError) {
            _ = try await session.accessToken()
            return .unclear("the session goes on")
        } catch .newSignInNeeded {
        } catch {
            return .unclear("the session ended for another reason: \(error)")
        }
        do throws(SignInError) {
            let again = try await client.signIn { page, _ in try await Visitor.ayu.signIn(on: page) }
            return again.user == Visitor.ayu.name ? .refused : .unclear("somebody else is signed in")
        } catch {
            return .unclear("Ayu can't sign in again: \(error)")
        }
    }

    /// Asks `scripts/drill` for a debugger, unless there is one, and waits until the library sees it. It stays until the app ends.
    @MainActor
    private static func debuggerComes(to client: SignetClient) async -> Bool {
        if !client.device.hasDebugger {
            print("DEBUGGER WANTED \(getpid()).")
            // Otherwise the line would wait in the app until there are more.
            fflush(nil)
        }
        // Three minutes, because the first start of `lldb` on a slow Mac takes long.
        for _ in 1...1800 {
            if client.device.hasDebugger { return true }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return false
    }
}
