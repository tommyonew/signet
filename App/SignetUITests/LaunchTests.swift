import XCTest

final class LaunchTests: XCTestCase {
    @MainActor
    func testTheAppStartsAndShowsItsName() {
        continueAfterFailure = false
        let app = XCUIApplication()

        app.launch()

        XCTAssertTrue(app.staticTexts["Signet"].waitForExistence(timeout: 10))
    }
}
