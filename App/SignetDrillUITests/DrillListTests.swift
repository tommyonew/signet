import XCTest

/// The list in the drill build. Its attacks run against the servers that `make test` starts on this Mac.
@MainActor
final class DrillListTests: XCTestCase {
    private let app = XCUIApplication()

    override func setUp() async throws {
        continueAfterFailure = false
        app.launch()
        app.tabBars.buttons["Drills"].tap()
    }

    private func row(_ id: String) -> XCUIElement { app.cells[id] }

    /// Waits until a row shows a text that begins like this.
    private func shows(_ id: String, _ text: String, within seconds: TimeInterval = 10) -> Bool {
        row(id).staticTexts.matching(NSPredicate(format: "label BEGINSWITH %@", text)).firstMatch.waitForExistence(timeout: seconds)
    }

    func testTheListShowsAllEightDrillsAndRunsTheOneThatIsTapped() {
        for number in 1...8 { XCTAssertTrue(row("D\(number)").waitForExistence(timeout: 10), "D\(number) is missing") }
        XCTAssertEqual(app.cells.count, 8)

        row("D2").tap()

        XCTAssertTrue(shows("D2", "Passed. Every attack was refused, and every control succeeded.", within: 60))
        XCTAssertTrue(shows("D1", "Tap to run"), "only the drill that was tapped may run")
    }

    func testOneButtonRunsEveryDrillThatCanRunHere() {
        app.navigationBars.buttons["Run all"].tap()

        for number in 1...6 { XCTAssertTrue(shows("D\(number)", "Passed.", within: 60), "D\(number) didn’t pass") }
        // These two need the Mac, and the list must not claim anything about them.
        XCTAssertTrue(shows("D7", "Runs only from the Mac: make drill"))
        XCTAssertTrue(shows("D8", "Runs only from the Mac: make audit"))
    }
}
