"""Verify the CI artifact before extracting it over a checkout with tracked bindings."""

import os
from collections import Counter
from pathlib import Path
from tarfile import open as open_tar

from lib.check_assets import BINDINGS, SHARED, check_digest

PACKAGES = ("web/portal/pkg-web", "web/portal/pkg", "web/extension/pkg")
GENERATED = (*BINDINGS, "wsnet_web.d.ts", "wsnet_web_bg.wasm.d.ts")
FILES = (
    *(f"{folder}/{name}" for folder in PACKAGES for name in GENERATED),
    *(f"web/extension/shared/{name}" for name in SHARED),
)


def check_bundle(path, expected):
    check_digest(path, path.read_bytes(), expected)
    with open_tar(path, "r:gz") as archive:
        files = Counter()
        for entry in archive:
            if entry.isdir() and entry.name in (*PACKAGES, "web/extension/shared"):
                continue
            if not entry.isfile() or not entry.size:
                raise ValueError(f"invalid binding entry {entry.name}")
            files[entry.name] += 1
        required = Counter(FILES)
        if files != required:
            raise ValueError(f"missing {list(required - files)}, extra {list(files - required)}")


if __name__ == "__main__":
    check_bundle(Path("wasm-bindings.tar.gz"), os.environ["WSNET_BINDINGS_SHA256"])
