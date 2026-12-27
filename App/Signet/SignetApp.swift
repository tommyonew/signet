import SwiftUI
#if DRILLS
import SignetDrills
#endif

@main
struct SignetApp: App {
    init() {
        #if DRILLS
        DrillRun.startIfAsked()
        #endif
    }

    var body: some Scene {
        WindowGroup {
            HomeView()
        }
    }
}
