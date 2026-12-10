# Security Policy

See [docs/threat-model.md](./docs/threat-model.md) for `porin`'s exact cryptographic guarantees, metadata boundaries, and endpoint assumptions.

## Supported Versions

While `porin` is in `0.x`, only the latest minor release (`0.1.x`) receives security fixes.

| Version | Supported |
| :--- | :--- |
| `0.1.x` / `main` | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

Please **do not open a public GitHub Issue** for suspected security vulnerabilities.

Report privately via GitHub **Security -> Advisories -> Report a vulnerability** (Private Vulnerability Reporting).

Please include:
- Affected component (`PorinCrypto`, `SharedKit`, `Workers/relay`, `MacApp`, `CLI/porin`, or `iOSApp`) and commit/tag
- Minimal reproduction steps or proof-of-concept
- Impact assessment and any assumptions required

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
