import AppKit
import SwiftUI

@MainActor
final class PorinAppDelegate: NSObject, NSApplicationDelegate {
    func application(_ application: NSApplication, open urls: [URL]) {
        MacAppState.shared.handleIncomingOSURLs(urls)
    }
}

@main
struct PorinMacApp: App {
    @NSApplicationDelegateAdaptor(PorinAppDelegate.self) private var delegate
    @State private var appState = MacAppState.shared
    @AppStorage(AppearanceMode.storageKey) private var appearanceRaw: String = AppearanceMode.system.rawValue

    private var appearance: AppearanceMode {
        AppearanceMode(rawValue: appearanceRaw) ?? .system
    }

    var body: some Scene {
        MenuBarExtra {
            MenuBarPopoverView(state: appState)
                .preferredColorScheme(appearance.colorScheme)
        } label: {
            Image(nsImage: PorinMenuBarIcon.templateImage())
                .accessibilityLabel("porin")
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView(state: appState)
                .preferredColorScheme(appearance.colorScheme)
        }

        Window("Diagnostics", id: "diagnostics") {
            DiagnosticsView(state: appState)
                .preferredColorScheme(appearance.colorScheme)
        }
    }
}
