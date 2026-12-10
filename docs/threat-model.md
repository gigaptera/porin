# porin Threat Model

This document defines the exact cryptographic guarantees, metadata visibility, endpoint trust boundaries, and abuse controls implemented in `porin` (wire protocol `porin-e2e-v1`).

For vulnerability reporting, see [SECURITY.md](../SECURITY.md). For full design details, see [DESIGN.md](../DESIGN.md).

---

## 1. What the Relay (`porin.gigaptera.com`) and Phase 2 APNs Observe

`porin` provides **zero-knowledge payload confidentiality**, not anonymity or zero-metadata routing. A relay operator (whether the hosted `porin.gigaptera.com` instance or a self-hosted Cloudflare Worker) can observe:

- **Transport metadata**: Client source IP addresses, WebSocket connect/disconnect timestamps, Durable Object wakeups, and ciphertext frame sizes/timing (application data chunks are framed up to `32 KiB` inside encrypted records).
- **Edge-authentication identifiers**: Base64url-encoded `Ed25519` public keys (`macPub`, `clientPub`, `peerPub`), peer role (`mac` or `ios`), connection mode (`session` or `pair`), single-use admission `nonce`, and Unix timestamps (`ts`) presented on `/v1/ws` query parameters.
- **Universal Link fallback path (`/r/:macShort/:reqId`)**: Opaque `macShort` and `reqId` path segments if a fallback HTML page is requested over HTTPS. The Worker validates both against `/^[A-Za-z0-9_-]{1,64}$/` and responds with `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and zero server-side storage or logging.
- **Phase 2 APNs push metadata (planned)**: When push notifications are enabled in Phase 2, the relay and Apple APNs observe the destination APNs device token, push timestamps, app bundle topic, and `< 800B` encrypted envelope size. Full target URLs are structurally omitted from `PushNotificationClaims` and fetched only after E2E WebSocket reconnection via `GetRequest`.

---

## 2. What the Relay and APNs Cannot Read or Forge

All application control messages and forwarded loopback TCP streams are encrypted end-to-end between paired Mac and iPhone devices:

- **Long-term identity keys are signing-only**: Pairing exchanges and pins `Ed25519` (`Curve25519.Signing.PublicKey`) identity keys. Static long-term `X25519` encryption keys are forbidden to prevent nonce reuse and preserve forward secrecy.
- **Per-connection ephemeral ECDH + SIGMA mutual authentication**: Every WebSocket reconnect runs `SessionHandshake` (`porin-e2e-v1`): each side generates an ephemeral `X25519` key pair and 16-byte nonce, signs the canonical handshake transcript (`"porin-e2e-v1"` + both identity keys, ephemeral keys, and nonces) with its `Ed25519` key, and verifies the peer against its pinned public key.
- **Directional `ChaChaPoly` keys & strictly contiguous nonces**: `HKDF-SHA256` derives separate `mac->ios` and `ios->mac` symmetric keys. Each record carries an 8-byte big-endian sequence number (`seq`) enforced strictly contiguous (`seq == lastSeenSeq + 1`) to reject replay, reordering, and mid-stream drops. (Clean transport EOF after the final record is not distinguished from silent truncation at the record layer alone.)
- **Scoped `ForwardGrant` authorization**: Loopback TCP forwarding (`STREAM_OPEN`) requires an active 128-bit `grantId` issued by the Mac for that specific handoff and unprivileged port (`1024...65535`).
- **Phase 2 `SealedPushBox` authentication**: `PorinCrypto` seals `PushNotificationClaims` with ephemeral `X25519` + `ChaChaPoly` (`"porin-push-v1"`) and signs with the Mac `Ed25519` key; the iOS Notification Service Extension verifies the pinned Mac signature *before* decrypting.

---

## 3. Endpoints In Scope vs Out of Scope

- **Trusted endpoints & key storage profiles**: `porin` assumes the user's Mac (`MacApp` / `CLI/porin`) and iPhone (`iOSApp`) operating systems are not compromised. `AppKeyStore` uses `KeychainKeyStore` (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) on Developer-signed builds, and explicitly falls back to verified-FD `0700`/`0600` `FileKeyStore` on unsigned/ad-hoc debug builds and CLI invocations lacking Keychain entitlements.
- **Out of scope**:
  - Malware or root/privileged inspection running on the Mac or iPhone itself.
  - Malicious processes running under the **same macOS UID** (same-UID processes share local trust boundaries; Wire E2E does not isolate same-UID local attackers).
  - Physical shoulder-surfing of unlocked screens or copy codes.
- **Local boundary mitigations implemented**:
  - **Local IPC (`LocalSocketServer`)**: Unix domain socket lives under `0700` directory with `0600` socket permissions and verifies `getpeereid()` (`peerUID == getuid()`).
  - **URL validation (`ValidatedHandoffURL`)**: External handoffs allow `https://` only (`http://` restricted to loopback), reject `userinfo` (`user@host`), and flag Punycode IDN hosts (`xn--`).
  - **Port denylist (`PortPolicy` / `SafeCallbackPort`)**: Rejects privileged ports `< 1024` (`UnprivilegedPort`), blocks system remote-access ports (`22`, `445`, `548`, `3283`, `5900`), and blocks unauthenticated local daemon ports (`2375`, `5432`, `6379`, `9222`, `11434`, `27017`) for companion binding, Active Localhost one-tap requests, AND automatically extracted OAuth callback redirects.
  - **Request-scoped teardown**: Request completion, cancellation, expiry, and peer revocation immediately revoke `ForwardGrant` authority and reset open forwarding streams.
  - **UI & Clipboard isolation**: Zero overlays atop `SFSafariViewController`; `--code` clipboard copies use `.localOnly: true` with 300-second expiry.
  - **Secret output safety**: No arbitrary file-write parameter in MCP (`secret_out_path` is disallowed by `scripts/verify_invariants.py`); `SecretSink` opens parent directory FDs FIRST (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW`), verifies `fstat` ownership and `0700` permissions, and writes strictly via `openat(..., O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)`.

---

## 4. Abuse Controls & Self-Hosting

- **Fail-closed Relay allowlist & pair-scoped DO routing**: `Workers/relay` rejects **all** `/v1/ws` connections with HTTP `403` unless `ALLOWED_MAC_IDS` is explicitly populated. Optional `ALLOWED_CLIENT_IDS` is recommended post-pairing to pin your iPhone key at the edge. Inside the Durable Object, `mode=pair` is isolated from `mode=session`, `mode=session` routes strictly between the paired `(mac, peerPub)` pair (preventing unrelated phones from injecting or eavesdropping frames), and single-use admission nonces are rejected on replay (`403`).
- **Edge signature & clock-skew window**: Every `/v1/ws` upgrade verifies an `Ed25519` signature over `"porin-ws-v1\n<role>\n<macPub>\n<clientPub>\n<mode>\n<peerPub>\n<nonce>\n<ts>"` within a `±60s` timestamp window (`MAX_CLOCK_SKEW_SECONDS = 60`).
- **Stream & memory bounds**: `MuxConstants` enforces `32 KiB` max `STREAM_DATA` chunk size, `256 KiB` initial per-stream credit window, `64` max concurrent streams, and `8 MiB` total send queue cap (`PriorityRoundRobinScheduler`).
- **Self-hosting**: Users do not need to trust a shared public relay. Deploy `Workers/relay` to your own Cloudflare account using [Workers/relay/wrangler.toml.example](../Workers/relay/wrangler.toml.example) and set `RELAY_HOST` in `Config/Config.xcconfig` (picked up automatically by `Makefile`, `PorinRelayHost`, and iOS Associated Domains) or pass `--relay` on `porin pair`.
