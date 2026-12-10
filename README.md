# porin

Harness-agnostic remote browser handoff & `localhost` loopback bridge between a headless Mac at home and an iPhone via a zero-knowledge E2E WebSocket relay.

Security & Trust Model: [SECURITY.md](./SECURITY.md) · [docs/threat-model.md](./docs/threat-model.md) · [DESIGN.md](./DESIGN.md)

**Download**: [iPhone on the App Store](https://apps.apple.com/app/id6845595204) · [macOS App & CLI Releases](https://github.com/gigaptera/porin/releases/latest)

```text
CLI / DevServer ──(local IPC)──> MacApp ══(WSS + CryptoKit E2EE)══> Cloudflare Relay DO
                                                                           │ (ciphertext only)
iPhone SFSafariViewController <──(127.0.0.1 / ::1)── iOSApp <══════════════╝
```

## Quickstart

Install **porin** on iPhone from the [App Store](https://apps.apple.com/app/id6845595204) and download the notarized macOS app & CLI from [GitHub Releases](https://github.com/gigaptera/porin/releases/latest), or build from source:

```sh
git clone https://github.com/gigaptera/porin.git && cd porin
make check        # Verify structural invariants, SharedKit Swift tests, and Relay tests
make build-cli && make build-mac
```

Launch `MacApp` and pair your iPhone once (note: starting `porin pair` opens a temporary pairing session while active):

```sh
porin pair                                                  # Print pairing ticket JSON (QR in MacApp Settings -> Devices)
```

Once paired and connected, hand off a CLI login or local dev server:

```sh
porin link "https://github.com/login/device" --code ABCD-1234
porin open "http://localhost:5173" --title "Vite Preview" --wait --timeout 300
```

## Architecture Highlights

- **100% Pure Apple SDKs**: `PorinCrypto` (`CryptoKit` + `Foundation` only) and `SharedKit` (Swift 6 strict concurrency, `Network.framework`) with zero Rust or C FFI dependencies.
- **In-App `SFSafariViewController` Only**: Preserves `porin`'s isolated persistent Safari data store, OS AutoFill, Face ID passkeys, and dual-stack loopback forwarding (`127.0.0.1` + `[::1]`) with 2FA background app-switch recovery (`Accept & Hold`).
- **Zero-Knowledge E2E Relay**: Single Cloudflare Worker (`Workers/relay`) providing Durable Object WebSocket Hibernation ciphertext piping, fail-closed `ALLOWED_MAC_IDS` edge auth, and static Universal Link AASA (`/r/*`).
- **Harness-Agnostic Entry Points**: macOS Default Browser Router (`/usr/bin/open`), `$BROWSER` shim, and `porin` CLI (`pair`, `link`, `open`, `wait`, `ports`, `status`, `--version`).

## `0.x` Stability & Support Policy

- **Pre-`1.0.0` compatibility**: During `0.x`, CLI flags, UI flows, and local IPC formats may change between minor versions. Wire protocol `porin-e2e-v1` is explicitly version-checked on handshake; breaking changes are announced at least one minor release ahead.
- **Best-effort maintenance**: `porin` is maintained as a solo OSS project with **no SLA**.
- **Supported targets**: macOS 15+ (non-sandboxed + Hardened Runtime, logged-in GUI user session), iOS 18+, and Cloudflare Workers / Node 22+ for `Workers/relay`.

## Non-Goals

- No `NEPacketTunnelProvider` VPN extension or system-wide network interception.
- No custom UI overlays atop `SFSafariViewController`.
- No forwarding of privileged ports (`< 1024`) or default-blocked local/remote daemons (`22`, `9222`, `5432`, etc.).
- No arbitrary file-write paths exposed to MCP tools.
- Not an anonymity network (see [docs/threat-model.md](./docs/threat-model.md) for relay metadata visibility).

## Self-Hosting & Configuration

1. Copy [Config/Config.xcconfig.example](./Config/Config.xcconfig.example) to `Config/Config.xcconfig` and set your `DEVELOPMENT_TEAM` and `RELAY_HOST`. `Makefile` builds automatically pass `Config/Config.xcconfig` (`PorinRelayHost` Info.plist key and iOS `applinks:$(RELAY_HOST)` entitlement).
2. Copy [Workers/relay/wrangler.toml.example](./Workers/relay/wrangler.toml.example) and [Workers/relay/.dev.vars.example](./Workers/relay/.dev.vars.example) to configure `ALLOWED_MAC_IDS` (and optionally `ALLOWED_CLIENT_IDS` after pairing) and deploy your own Cloudflare Worker relay.
3. Run `make generate-xcode` (requires `xcodegen`) or `make build-ios-sim` to generate and build Xcode targets. Developer-signed macOS/iOS builds lock `AppKeyStore` to `KeychainKeyStore` at startup (surfacing Keychain errors directly without silent fallback); unsigned/ad-hoc debug builds, CLI, and unsigned Simulator builds lacking Keychain entitlements use verified-FD `0700`/`0600` `FileKeyStore`.

## Documentation & License

- [DESIGN.md](./DESIGN.md) — Full audited architecture specification
- [CHANGELOG.md](./CHANGELOG.md) — Release and development history
- [SECURITY.md](./SECURITY.md) — Vulnerability reporting policy
- [PRIVACY.md](./PRIVACY.md) — Privacy policy (no data collection)
- [docs/threat-model.md](./docs/threat-model.md) — Cryptographic & metadata trust boundaries
- Licensed under the **Apache License 2.0** ([LICENSE](./LICENSE), [NOTICE](./NOTICE)).
