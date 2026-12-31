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
            #if DRILLS
            TabView {
                HomeView().tabItem { Label("App", systemImage: "person.crop.circle") }
                DrillList().ignoresSafeArea().tabItem { Label("Drills", systemImage: "shield") }
            }
            #else
            HomeView()
            #endif
        }
    }
}
