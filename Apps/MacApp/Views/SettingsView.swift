import SwiftUI

struct SettingsView: View {
    @Bindable var state: MacAppState
    @AppStorage(AppearanceMode.storageKey) private var appearanceRaw: String = AppearanceMode.system.rawValue

    var body: some View {
        TabView {
            generalTab
                .tabItem {
                    Label("General", systemImage: "gear")
                }

            routingTab
                .tabItem {
                    Label("Routing", systemImage: "arrow.triangle.branch")
                }

            PairingView(state: state)
                .tabItem {
                    Label("Devices", systemImage: "iphone")
                }
        }
        .padding(20)
        .frame(width: 480, height: 360)
    }

    private var generalTab: some View {
        Form {
            Section("Desktop Fallback Browser (Local Mode)") {
                Picker("Fallback Browser", selection: $state.preferredBrowserBundleID) {
                    ForEach(state.installedBrowsers) { browser in
                        Text(browser.displayName).tag(browser.bundleIdentifier)
                    }
                }

                LabeledContent("System Default HTTP") {
                    Text(state.isDefaultHTTPBrowser ? "porin (Active)" : (state.defaultHandlerBundleID ?? "Other"))
                        .foregroundStyle(state.isDefaultHTTPBrowser ? .green : .secondary)
                }

                Button("Set as Default Browser in System Settings...") {
                    let appURL = Bundle.main.bundleURL
                    NSWorkspace.shared.setDefaultApplication(at: appURL, toOpenURLsWithScheme: "https") { _ in
                        NSWorkspace.shared.setDefaultApplication(at: appURL, toOpenURLsWithScheme: "http") { _ in
                            Task { @MainActor in
                                state.refreshPortsAndPresence()
                            }
                        }
                    }
                }
            }

            Section("Relay") {
                TextField("Relay Host", text: $state.relayHost)
                    .font(.system(.body, design: .monospaced))
            }

            Section("Appearance") {
                Picker("Theme", selection: $appearanceRaw) {
                    ForEach(AppearanceMode.allCases) { mode in
                        Text(mode.label).tag(mode.rawValue)
                    }
                }
                .pickerStyle(.segmented)
            }
        }
        .formStyle(.grouped)
    }

    private var routingTab: some View {
        Form {
            Section("Headless Auto Safety") {
                Text("When headless, screen-locked, with 0 active displays, or invoked over SSH, Auto mode always routes to iPhone.")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                Slider(
                    value: $state.idleThresholdSeconds,
                    in: 15...600,
                    step: 15
                ) {
                    Text("HID Idle Threshold: \(Int(state.idleThresholdSeconds))s")
                }
            }
        }
        .formStyle(.grouped)
    }
}
