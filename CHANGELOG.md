# Changelog

All notable changes to `porin` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-11

### Changed
- **MacApp Icon & Menu Bar Icon**: Bundled `Resources/AppIcon.icon` into `MacApp` and replaced the menu bar extra symbol with `PorinMenuBarIcon`, drawn from exact 1:1 SVG closed paths of `AppIcon.icon`.
- **Mac Menu Bar Popover**: Replaced the cramped inline segmented `Picker` and unbalanced `...` footer links in `MenuBarPopoverView` with a full-width icon-paired `Routing` control (`Auto` / `Phone` / `Mac`), compact capsule `Send` pills for active localhost ports, and an evenly balanced 3-button footer (`Diagnostics` / `Settings` / `Quit`).
- **iOS QR Pairing & Pre-Launch Confirm**: Added mint viewfinder corner reticle, immediate haptic feedback, `.ultraThinMaterial` `Pairing…` progress overlay, in-sheet error banner + `Scan Again` with 3.5s duplicate cooldown, proper `.notDetermined` camera permission handling, and clean session teardown on dismiss in `QRScannerView`; shortened confirm sheet title to `Confirm` and added tap-to-copy + `Copies on Open` feedback in `PreLaunchConfirmView`.

## [0.1.0] - 2026-12-10

### Added
- `PorinCrypto` pure `CryptoKit` target: `Ed25519` identity keys, `SessionHandshake` (`porin-e2e-v1` ephemeral `X25519` + SIGMA transcript verification + monotonic `uint64` `ChaChaPoly` records), and `SealedPushBox` (`porin-push-v1` envelope primitives).
- `SharedKit` Swift 6 strict-concurrency core: `MuxFrame` (`32 KiB` chunking, `256 KiB` credit flow control), `ControlMessage` / `IPCProtocol`, `DualStackLoopbackProxy` (`127.0.0.1` + `[::1]` `BoundOrigin`, `Accept & Hold`, `NonMutatingHttpTap`), `ForwardGrant`, `ValidatedHandoffURL`, `UnprivilegedPort` / `PortPolicy`, `SecretSink`, `RedirectUriPortExtractor`, `PeerStore`, and `WebSocketRelayClient`.
- `Workers/relay` Cloudflare Worker + Durable Object WebSocket Hibernation ciphertext relay (`ALLOWED_MAC_IDS` fail-closed edge auth, static `/.well-known/apple-app-site-association`, and `/r/:macShort/:reqId` Universal Link fallback HTML).
- `MacApp` (`LSUIElement`, non-sandboxed + Hardened Runtime) menu bar router, `DefaultBrowserRouter`, `PresenceEvaluator` (`Auto` / `Phone` / `Mac`), `LibprocPortScanner`, and `LocalSocketServer` (`0700`/`0600` + `getpeereid()`).
- `CLI/porin` subcommands (`pair`, `link`, `open`, `wait`, `ports`, `status`, `--version`) and `Apps/iOSApp` (`HomeView`, `QRScannerView`, `PreLaunchConfirmView`, `SafariSheetView`, `PostDismissView`, `DiagnosticsView`, 2FA background recovery).
- OSS governance baseline (`LICENSE` Apache-2.0, `NOTICE`, `SECURITY.md`, `docs/threat-model.md`, GitHub Actions CI, issue templates, and weekly Dependabot grouping).
