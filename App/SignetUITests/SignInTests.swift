import XCTest

/// Signs in on the real page of the test server, which `make test` starts.
@MainActor
final class SignInTests: XCTestCase {
    private let app = XCUIApplication()

    override func setUp() async throws {
        continueAfterFailure = false
        app.launch()
        XCTAssertTrue(app.staticTexts["You are signed out."].waitForExistence(timeout: 10))
    }

    /// Opens the page. iOS may ask first whether the app may use the site, and only the system can answer that.
    private func openPage() {
        app.buttons["Sign in"].tap()
        let question = XCUIApplication(bundleIdentifier: "com.apple.springboard").alerts.buttons["Continue"]
        let field = app.webViews.textFields["Name"]
        let end = Date(timeIntervalSinceNow: 30)
        while !field.exists && Date() < end {
            if question.exists { question.tap() }
            _ = field.waitForExistence(timeout: 1)
        }
        XCTAssertTrue(field.exists)
    }

    private func fill(password: String) {
        let name = app.webViews.textFields["Name"], word = app.webViews.secureTextFields["Password"]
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
        XCTAssertTrue(app.webViews.staticTexts["That name and password don’t match."].waitForExistence(timeout: 10))
        XCTAssertFalse(app.staticTexts["You are signed in."].exists)

        fill(password: "made-up-1")
        XCTAssertTrue(app.staticTexts["You are signed in."].waitForExistence(timeout: 10))
    }

    func testClosingThePageSignsNobodyIn() {
        openPage()

        app.buttons["Cancel"].tap()

        XCTAssertTrue(app.staticTexts["You closed the sign-in page."].waitForExistence(timeout: 10))
        XCTAssertTrue(app.buttons["Sign in"].exists)
    }
}
