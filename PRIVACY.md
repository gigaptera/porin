# Privacy Policy for porin

Effective date: December 10, 2026

`porin` ("we", "our", or the app **"porin - Mac Browser Handoff"**) is an open-source utility developed by Gigaptera (`https://github.com/gigaptera/porin`) that securely hands off browser links and temporary local development previews from your paired Mac to your iPhone.

We designed `porin` so we never see, collect, or monetize the links you open or the data inside your sessions.

---

## 1. Data We Do Not Collect

- **No accounts or profiles**: `porin` does not require registration, email addresses, phone numbers, or user accounts.
- **No analytics, ads, or third-party tracking SDKs**: Neither the iOS app nor the Mac companion contains analytics frameworks, crash telemetry brokers, advertising identifiers, or cross-app tracking.
- **No browsing content collection**: URLs, OAuth confirmation codes, and forwarded `localhost` HTTP/WebSocket traffic are end-to-end encrypted (`porin-e2e-v1`) using `Ed25519` device identities, ephemeral `X25519` key exchange, and `ChaChaPoly` authenticated encryption between your paired Mac and iPhone. The relay cannot decrypt or forge payloads.

---

## 2. Permissions & On-Device Storage

- **Camera (`NSCameraUsageDescription`)**: Used solely on your iPhone to scan the pairing QR code shown by your Mac inside the local pairing view. Camera frames are processed strictly in memory on-device and are never saved, logged, or transmitted.
- **On-Device Keychain & Settings**: Your device's `Ed25519` signing identity and pinned Mac public keys are stored locally in Apple Keychain / app sandbox storage, alongside your local routing preferences (`Auto` / `Phone` / `Mac`), appearance preference, and configured relay host. Removing a paired Mac revokes its trust key and active forwarding grants.
- **In-App Safari Isolation (`SFSafariViewController`)**: Handoff links open using Apple's system `SFSafariViewController` with persistent cookies, AutoFill, and Passkeys managed entirely by iOS. `porin` does not inject scripts into pages or inspect web content displayed inside `SFSafariViewController`.

---

## 3. Relay Transport & Self-Hosting Metadata Disclosure

When you use the hosted relay (`porin.gigaptera.com`), the relay acts strictly as a zero-knowledge encrypted message pipe:

- **Transient transport & edge-admission metadata**: Like any standard WebSocket service, the Cloudflare Worker relay observes your client IP address, connection timestamps, public `Ed25519` device identifiers presented for edge authentication, single-use admission nonces, and ciphertext frame sizes/timing while a connection is open. Ciphertext messages are forwarded immediately in memory and are not stored at rest in a database.
- **Universal Link fallback route (`/r/:macShort/:reqId`)**: If opened outside the app via Universal Links, the path contains only an opaque short device prefix and request identifier (no destination URL). The endpoint sets `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and performs no server-side URL logging.
- **Self-Hosting Option**: Because `porin` is open-source (`Workers/relay`), you can deploy the relay to your own Cloudflare account and configure your Mac and iPhone to connect exclusively to your private relay host.

For exact cryptographic guarantees and threat boundaries, see [SECURITY.md](./SECURITY.md) and [docs/threat-model.md](./docs/threat-model.md).

---

## 4. Children's Privacy

`porin` is a developer and productivity utility not directed at children under 13 (or the applicable age of digital consent in your jurisdiction), and we do not knowingly collect personal information from children.

---

## 5. Contact & Support

- **Support & Questions**: Open an issue at `https://github.com/gigaptera/porin/issues`
- **Security Vulnerabilities**: Report privately via GitHub Security Advisories (`https://github.com/gigaptera/porin/security/advisories`) as described in [SECURITY.md](./SECURITY.md).
