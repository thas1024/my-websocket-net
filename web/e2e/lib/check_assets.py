"""Read-only checks for the local Hub started by test-embedded-assets.mjs."""

from hashlib import sha256
from http.client import HTTPConnection
from io import BytesIO
import os
from pathlib import Path
from sys import argv
from zipfile import ZipFile

WEB = Path(__file__).resolve().parents[2]
PORTAL = WEB / "portal"
EXTENSION = WEB / "extension"
CORE = "wsnet_web_bg.wasm"
BINDINGS = ("wsnet_web.js", CORE)
SHARED = ("arm.js", "bytes.js", "exit-service.js", "map-service.js",
          "services.js", "session-link.js")
EXT_FILES = (
    "manifest.json", "arm-bridge.js", "background.js", "content.js",
    "popup.html", "popup.js", "offscreen.html", "offscreen.js",
    *(f"pkg/{name}" for name in BINDINGS),
    *(f"shared/{name}" for name in SHARED),
)


def download(route):
    # Local fixture only. No redirects, proxies or user-supplied hosts.
    conn = HTTPConnection("127.0.0.1", 18701, timeout=15)
    try:
        conn.request("GET", route)
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"{route} returned HTTP {response.status}")
        return response.read()
    finally:
        conn.close()


def check_digest(label, data, expected):
    actual = sha256(data).hexdigest()
    if actual != expected:
        raise ValueError(f"{label} SHA-256 {actual}, expected {expected}")


def check_file(label, data, source):
    check_digest(label, data, sha256(source.read_bytes()).hexdigest())


def check_zip(data, destination=None):
    # Check the exact inventory independently of the files present on disk.
    # Read by ZipInfo so Python validates the local headers and CRC as well.
    with ZipFile(BytesIO(data)) as archive:
        if sorted(archive.namelist()) != sorted(EXT_FILES):
            raise ValueError(f"unexpected extension ZIP entries {archive.namelist()}")
        for entry in archive.infolist():
            name = entry.filename
            check_file(name, archive.read(entry), EXTENSION / name)
        # Only the exact, validated inventory may reach the browser profile.
        if destination is not None:
            Path(destination).mkdir()
            archive.extractall(destination)


def verify(binary, digest):
    image = sha256(binary.read_bytes()).hexdigest()
    check_digest("/download/wsnet", download("/download/wsnet"), image)
    for folder in (PORTAL / "pkg-web", PORTAL / "pkg", EXTENSION / "pkg"):
        check_digest(folder / CORE, (folder / CORE).read_bytes(), digest)
    for name in (*SHARED, "main.js", "style.css", "index.html",
                 *(f"pkg-web/{file}" for file in BINDINGS)):
        route = "/portal/" if name == "index.html" else f"/portal/{name}"
        check_file(route, download(route), PORTAL / name)
        if name in SHARED:
            # The shared copy comes from the Linux WASM job. Windows Git
            # checkouts may use CRLF. Only normalize this source comparison.
            source = (PORTAL / name).read_bytes()
            shared = (EXTENSION / "shared" / name).read_bytes()
            if source.replace(b"\r\n", b"\n") != shared.replace(b"\r\n", b"\n"):
                raise ValueError(f"stale extension copy of {name}")
    check_file("extension browser binding", (EXTENSION / "pkg/wsnet_web.js").read_bytes(),
               PORTAL / "pkg-web/wsnet_web.js")
    check_zip(download("/download/extension.zip"), os.getenv("WSNET_EXTENSION_OUTPUT"))
    print(f"native_sha256={image} wasm_sha256={digest} extension_files={len(EXT_FILES)}")


if __name__ == "__main__":
    verify(Path(argv[1]), argv[2])
