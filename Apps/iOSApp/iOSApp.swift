import SwiftUI

@main
struct PorinIOSApp: App {
    @Environment(\.scenePhase) private var scenePhase
    @State private var appState = PorinIOSAppState()
    @AppStorage(AppearanceMode.storageKey) private var appearanceRaw: String = AppearanceMode.system.rawValue

    private var appearance: AppearanceMode {
        AppearanceMode(rawValue: appearanceRaw) ?? .system
    }

    var body: some Scene {
        WindowGroup {
            HomeView(state: appState)
                .preferredColorScheme(appearance.colorScheme)
                .onOpenURL { url in
                    appState.handleIncomingURL(url)
                }
                .onChange(of: scenePhase) { _, newPhase in
                    appState.handleScenePhaseChange(newPhase)
                }
        }
    }
}
