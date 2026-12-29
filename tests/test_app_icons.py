"""The web app manifest must describe the icon files that are actually shipped."""

import json
import os
import struct

import pytest

STATIC = os.path.join(os.path.dirname(__file__), "..", "static")

with open(os.path.join(STATIC, "manifest.webmanifest"), encoding="utf-8") as f:
    PNG_ICONS = [i for i in json.load(f)["icons"] if i["type"] == "image/png"]


@pytest.mark.parametrize("icon", PNG_ICONS, ids=lambda i: i["sizes"])
def test_manifest_icon_has_its_declared_size(icon):
    with open(os.path.join(STATIC, os.path.basename(icon["src"])), "rb") as f:
        header = f.read(24)
    assert header[:8] == b"\x89PNG\r\n\x1a\n"
    width, height = struct.unpack(">II", header[16:24])
    assert f"{width}x{height}" == icon["sizes"]
