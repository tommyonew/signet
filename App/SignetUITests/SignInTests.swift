import XCTest

/// Signs in on the real page of the test server, which `make test` starts.
@MainActor
final class SignInTests: XCTestCase {
    private let app = XCUIApplication()
    private let system = XCUIApplication(bundleIdentifier: "com.apple.springboard")

    override func setUp() async throws {
        continueAfterFailure = false
        app.launch()
        // The simulator still keeps the sign-in of an earlier test, also when the app was deleted since.
        let start = app.buttons.matching(NSPredicate(format: "label IN %@", ["Unlock", "Sign in"])).firstMatch
        XCTAssertTrue(start.waitForExistence(timeout: 10))
        if app.buttons["Unlock"].exists { app.buttons["Sign out"].tap() }
        XCTAssertTrue(app.staticTexts["You are signed out."].waitForExistence(timeout: 10))
    }

    /// Waits for something to show. iOS may put its own questions in front of it: whether the app may open the page,
    /// and whether to save the password. A person would answer them, so the test does too.
    private func shows(_ element: XCUIElement, within seconds: TimeInterval = 30) -> Bool {
        let questions = [system.alerts.buttons["Continue"], app.buttons["Not Now"]]
        let end = Date(timeIntervalSinceNow: seconds)
        repeat {
            for answer in questions where answer.exists { answer.tap() }
            if element.waitForExistence(timeout: 1) { return true }
        } while Date() < end
        return false
    }

    private func openPage() {
        app.buttons["Sign in"].tap()
        // The first page after the simulator has started can take more than half a minute on a busy Mac.
        XCTAssertTrue(shows(app.webViews.textFields["Name"], within: 90))
    }

    private func fill(password: String) {
        let name = app.webViews.textFields["Name"], word = app.webViews.secureTextFields["Password"]
        XCTAssertTrue(shows(name))
        type("ayu", into: name)
        type(password, into: word)
        app.webViews.buttons["Sign in"].tap()
    }

    /// Types into a field of the page and makes sure that the text arrived. What is typed before the keyboard is up
    /// gets lost, and then the page would refuse the sign-in for the wrong reason.
    private func type(_ text: String, into field: XCUIElement) {
        for _ in 1...3 {
            field.tap()
            // With a hardware keyboard there is none on the screen, so its absence is no failure.
            _ = app.keyboards.firstMatch.waitForExistence(timeout: 2)
            field.typeText(text)
            // The page shows a password as dots, so only the length can be compared.
            let arrived = XCTNSPredicateExpectation(
                predicate: NSPredicate(format: "value MATCHES %@", ".{\(text.count)}"), object: field)
            if XCTWaiter().wait(for: [arrived], timeout: 5) == .completed { return }
            // Some of it may have arrived.
            field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: text.count))
        }
        XCTFail("The page didn’t get what was typed.")
    }

    func testTheUserSignsInOnTheServersPage() {
        openPage()

        // The control: a wrong password doesn't sign anyone in.
        fill(password: "wrong")
        XCTAssertTrue(shows(app.webViews.staticTexts["That name and password don’t match."]))
        XCTAssertFalse(app.staticTexts["You are signed in."].exists)

        fill(password: "made-up-1")
        // The page closes now, and so does any question about the password. A tap on it could come too late and fail.
        XCTAssertTrue(app.staticTexts["You are signed in."].waitForExistence(timeout: 30))
    }

    func testTheAppShowsWhoSignedIn() {
        openPage()

        fill(password: "made-up-1")

        XCTAssertTrue(app.staticTexts["User: ayu"].waitForExistence(timeout: 30))
        app.buttons["Sign out"].tap()
        XCTAssertTrue(app.staticTexts["You are signed out."].waitForExistence(timeout: 10))
        XCTAssertFalse(app.staticTexts["User: ayu"].exists)
    }

    /// The phone's report is clean here: on the simulator it is made up, and a debug build doesn't look for a debugger.
    func testTheServerDoesTheSensitiveActionForThisPhone() {
        openPage()
        fill(password: "made-up-1")
        XCTAssertTrue(app.staticTexts["User: ayu"].waitForExistence(timeout: 30))

        app.buttons["Transfer"].tap()

        XCTAssertTrue(app.staticTexts["The server did it. No money moved, because this is a test."].waitForExistence(timeout: 30))
        XCTAssertTrue(app.staticTexts["User: ayu"].exists)
    }

    /// The simulator's Keychain never asks for a face, so this shows only that the sign-in is stored and found again. The
    /// second restart opens the token that the first one stored: the older one is spent, and the server would refuse it.
    func testTheSignInIsStillThereAfterARestart() {
        openPage()
        fill(password: "made-up-1")
        XCTAssertTrue(app.staticTexts["You are signed in."].waitForExistence(timeout: 30))

        for _ in 1...2 {
            app.terminate()
            app.launch()
            XCTAssertTrue(app.staticTexts["Your sign-in is saved on this iPhone."].waitForExistence(timeout: 10))
            app.buttons["Unlock"].tap()
            XCTAssertTrue(app.staticTexts["Your saved sign-in is open."].waitForExistence(timeout: 30))
            // The phone doesn't store the name. It comes from the server, with the new tokens.
            XCTAssertTrue(app.staticTexts["User: ayu"].exists)
        }

        app.buttons["Sign out"].tap()
        XCTAssertTrue(app.staticTexts["You are signed out."].waitForExistence(timeout: 10))
        app.terminate()
        app.launch()
        XCTAssertTrue(app.staticTexts["You are signed out."].waitForExistence(timeout: 10))
    }

    /// The browser opens the impostor's page, because the phone trusts its certificate. The library refuses it only
    /// afterwards, so by then it may know the password, and the app must say so.
    func testTheAppWarnsAboutAPasswordThatWentToAnImpostor() {
        app.terminate()
        app.launchArguments = ["-issuer", "https://localhost:8445"]
        app.launch()
        openPage()
        fill(password: "made-up-1")

        let message = app.staticTexts["message"]
        let warns = NSPredicate(format: "label CONTAINS %@ AND NOT label CONTAINS %@", "change your password", "sent it nothing")
        expectation(for: warns, evaluatedWith: message)
        waitForExpectations(timeout: 30)
        XCTAssertTrue(app.buttons["Sign in"].exists)
        XCTAssertFalse(app.staticTexts["User: ayu"].exists)
    }

    func testClosingThePageSignsNobodyIn() {
        openPage()

        app.buttons["Cancel"].tap()

        XCTAssertTrue(shows(app.staticTexts["You closed the sign-in page."]))
        XCTAssertTrue(app.buttons["Sign in"].exists)
    }
}
