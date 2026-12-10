#!/usr/bin/env python3
"""Structural invariant checks enforced by Makefile (make check) and CI."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
failures: list[str] = []


def check_porin_crypto_purity() -> None:
    pkg = ROOT / "Packages/SharedKit/Package.swift"
    if pkg.exists():
        content = pkg.read_text()
        # Verify PorinCrypto target has dependencies: []
        m = re.search(
            r'\.target\(\s*name:\s*"PorinCrypto"[^)]*dependencies:\s*\[([^\]]*)\]',
            content,
            re.DOTALL,
        )
        if not m or m.group(1).strip() != "":
            failures.append("PorinCrypto target in Package.swift must have empty dependencies: []")

    crypto_dir = ROOT / "Packages/SharedKit/Sources/PorinCrypto"
    if crypto_dir.exists():
        for swift_file in crypto_dir.rglob("*.swift"):
            text = swift_file.read_text()
            for mod in ("Network", "SwiftUI", "UIKit", "AppKit", "SafariServices", "SharedKit"):
                if re.search(rf"^\s*import\s+{mod}\b", text, re.MULTILINE):
                    failures.append(f"{swift_file.relative_to(ROOT)} must not import {mod}")


def check_macapp_nonsandbox() -> None:
    mac_dir = ROOT / "Apps/MacApp"
    if mac_dir.exists():
        for ent in mac_dir.rglob("*.entitlements"):
            text = ent.read_text()
            if re.search(r"<key>com\.apple\.security\.app-sandbox</key>\s*<true/>", text):
                failures.append(f"{ent.relative_to(ROOT)} must not enable app-sandbox")

    proj = ROOT / "project.yml"
    if proj.exists():
        text = proj.read_text()
        if re.search(r"MacApp:.*?ENABLE_APP_SANDBOX:\s*(YES|true)", text, re.DOTALL):
            failures.append("project.yml must keep ENABLE_APP_SANDBOX: NO for MacApp")


def check_nse_dependency_isolation() -> None:
    proj = ROOT / "project.yml"
    if proj.exists():
        text = proj.read_text()
        m = re.search(r"iOSAppNotificationService:.*?(?=\n\s{2}[A-Za-z0-9_]+:|\Z)", text, re.DOTALL)
        if m and "SharedKit" in m.group(0) and "product: SharedKit" in m.group(0):
            failures.append("iOSAppNotificationService must only link PorinCrypto, never SharedKit")

    nse_dir = ROOT / "Apps/iOSAppNotificationService"
    if nse_dir.exists():
        for swift_file in nse_dir.rglob("*.swift"):
            text = swift_file.read_text()
            if re.search(r"^\s*import\s+(SharedKit|Network)\b", text, re.MULTILINE):
                failures.append(f"{swift_file.relative_to(ROOT)} must not import SharedKit or Network")


def check_no_safari_overlays() -> None:
    browser_dir = ROOT / "Apps/iOSApp/Browser"
    if browser_dir.exists():
        for swift_file in browser_dir.rglob("*.swift"):
            text = swift_file.read_text()
            if "SFSafariViewController" in text and "addSubview" in text:
                failures.append(f"{swift_file.relative_to(ROOT)} must not overlay subviews onto SFSafariViewController")
            if "UIWindow(" in text:
                failures.append(f"{swift_file.relative_to(ROOT)} must not create overlay UIWindow instances")


def check_no_mcp_secret_out_path() -> None:
    for folder in (ROOT / "CLI", ROOT / "Packages/SharedKit/Sources"):
        if folder.exists():
            for src in folder.rglob("*.swift"):
                if "secret_out_path" in src.read_text():
                    failures.append(f"{src.relative_to(ROOT)} must not expose secret_out_path")


PEM_PRIVATE_KEY_RE = re.compile(r"-{5}BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-{5}")


def check_no_secrets_committed() -> None:
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if any(part in {".git", ".build", "DerivedData", "node_modules"} for part in rel.parts):
            continue
        if path.suffix in {".p8", ".p12", ".mobileprovision"}:
            failures.append(f"Secret artifact must not be in repo: {rel}")
        if path.suffix in {".swift", ".ts", ".json", ".yml", ".xcconfig"}:
            try:
                content = path.read_text()
            except UnicodeDecodeError:
                continue
            if PEM_PRIVATE_KEY_RE.search(content):
                failures.append(f"Private key literal found in {rel}")


def main() -> int:
    check_porin_crypto_purity()
    check_macapp_nonsandbox()
    check_nse_dependency_isolation()
    check_no_safari_overlays()
    check_no_mcp_secret_out_path()
    check_no_secrets_committed()

    if failures:
        print("Structural invariant check FAILED:", file=sys.stderr)
        for item in failures:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print("All structural invariant checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
