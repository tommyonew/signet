import Foundation

/// Runs every drill when the app is started with `--run-drills`, writes the report and ends the app.
/// `make drill` reads the lines that start with `RESULT`.
public enum DrillRun {
    @MainActor
    public static func startIfAsked() {
        guard CommandLine.arguments.contains("--run-drills") else { return }
        Task {
            var allPassed = true
            for drill in Drill.all {
                let report = await drill.run()
                print(report.lines.joined(separator: "\n"))
                print("RESULT \(drill.id) \(report.hasPassed ? "passed" : "failed")")
                allPassed = allPassed && report.hasPassed
            }
            exit(allPassed ? 0 : 1)
        }
    }
}
