#!/usr/bin/env python3
"""Patch XcodeGen PBXFileReference entries for Icon Composer .icon bundles."""

from __future__ import annotations

from pathlib import Path
import re
import sys

pbxproj_path = Path(sys.argv[1] if len(sys.argv) > 1 else "porin.xcodeproj/project.pbxproj")
if not pbxproj_path.is_file():
    raise SystemExit(f"Missing pbxproj file: {pbxproj_path}")

text = pbxproj_path.read_text()
icon_ref_re = re.compile(
    r"([A-F0-9]+ /\* [^*]+\.icon \*/ = \{isa = PBXFileReference; )"
    r"(?:lastKnownFileType|explicitFileType) = folder;"
)
updated = icon_ref_re.sub(r"\1lastKnownFileType = folder.iconcomposer.icon;", text)

if updated != text:
    pbxproj_path.write_text(updated)

final_text = pbxproj_path.read_text()
if not re.search(
    r"/\* AppIcon\.icon \*/ = \{isa = PBXFileReference; lastKnownFileType = folder\.iconcomposer\.icon;",
    final_text,
):
    raise SystemExit("Expected AppIcon.icon PBXFileReference with lastKnownFileType = folder.iconcomposer.icon;")
