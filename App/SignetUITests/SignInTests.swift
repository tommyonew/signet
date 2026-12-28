import XCTest

/// Signs in on the real page of the test server, which `make test` starts.
@MainActor
final class SignInTests: XCTestCase {
    private let app = XCUIApplication()
    private let system = XCUIApplication(bundleIdentifier: "com.apple.springboard")

    override func setUp() async throws {
        continueAfterFailure = false
        app.launch()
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
        XCTAssertTrue(shows(app.webViews.textFields["Name"]))
    }

    private func fill(password: String) {
        let name = app.webViews.textFields["Name"], word = app.webViews.secureTextFields["Password"]
        XCTAssertTrue(shows(name))
        name.tap()
        name.typeText("ayu")
        word.tap()
        word.typeText(password)
        app.webViews.buttons["Sign in"].tap()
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

    func testClosingThePageSignsNobodyIn() {
        openPage()

        app.buttons["Cancel"].tap()

        XCTAssertTrue(shows(app.staticTexts["You closed the sign-in page."]))
        XCTAssertTrue(app.buttons["Sign in"].exists)
    }
}
