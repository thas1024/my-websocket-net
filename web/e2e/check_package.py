"""Package one native build and verify its target and embedded core before upload."""

from hashlib import sha256
import os
from pathlib import Path
import sys
import tarfile
import tomllib
from zipfile import ZipFile, ZIP_DEFLATED

from check_bindings import check_bundle
from lib.check_assets import CORE, PORTAL, check_digest

# Machine codes for 64-bit little-endian ELF, PE and Mach-O images.
MACHINES = {
    "x86_64-unknown-linux-gnu": 62,
    "aarch64-unknown-linux-gnu": 183,
    "x86_64-pc-windows-msvc": 0x8664,
    "aarch64-pc-windows-msvc": 0xAA64,
    "x86_64-apple-darwin": 0x01000007,
    "aarch64-apple-darwin": 0x0100000C,
}


def check_target(data, target):
    if target.endswith("-windows-msvc"):
        offset = int.from_bytes(data[60:64], "little")
        valid = data.startswith(b"MZ") and data[offset:offset+4] == b"PE\0\0"
        machine = data[offset+4:offset+6]
    elif target.endswith("-apple-darwin"):
        valid = data.startswith(b"\xcf\xfa\xed\xfe")
        machine = data[4:8]
    else:
        valid = data.startswith(b"\x7fELF\x02\x01")
        machine = data[18:20]
    if not valid or int.from_bytes(machine, "little") != MACHINES[target]:
        raise ValueError(f"image does not match {target}")


def filename(version, target):
    suffix = "zip" if target.endswith("-windows-msvc") else "tar.gz"
    return f"wsnet-{version}-{target}.{suffix}"


def executable(target):
    return "wsnet.exe" if target.endswith("-windows-msvc") else "wsnet"


def unpack(path, member):
    if path.suffix == ".zip":
        with ZipFile(path) as archive:
            if archive.namelist() != [member]:
                raise ValueError(f"unexpected ZIP inventory in {path}")
            return archive.read(member)
    with tarfile.open(path, "r:gz") as archive:
        entries = archive.getmembers()
        if len(entries) != 1 or entries[0].name != member or not entries[0].isfile():
            raise ValueError(f"unexpected tar inventory in {path}")
        if not entries[0].mode & 0o111:
            raise ValueError(f"non-executable image in {path}")
        return archive.extractfile(entries[0]).read()


def package(binary, target, version, core, out):
    data = binary.read_bytes()
    check_target(data, target)
    if not core or core not in data:
        raise ValueError(f"{target} does not contain the expected WASM")
    out.mkdir(exist_ok=True)
    path = out / filename(version, target)
    member = f"wsnet-{version}-{target}/{binary.name}"
    if path.suffix == ".zip":
        with ZipFile(path, "x", ZIP_DEFLATED) as archive:
            archive.write(binary, member)
    else:
        with tarfile.open(path, "x:gz") as archive:
            archive.add(binary, arcname=member)
    check_digest(member, unpack(path, member), sha256(data).hexdigest())
    receipt(path).write_text(sha256(path.read_bytes()).hexdigest() + "\n", encoding="ascii")
    return path


def receipt(path):
    return path.with_name(path.name + ".sha256")


def check_inventory(directory, version):
    expected = {filename(version, target) for target in MACHINES}
    actual = {p.name for p in directory.iterdir()}
    for name in expected & actual:
        path = directory / name
        if not path.is_file() or not path.stat().st_size:
            actual.remove(name)
    if expected != actual:
        raise ValueError(f"missing {sorted(expected - actual)}, extra {sorted(actual - expected)}")


def verify_download(folder, target, version, core):
    path = folder / filename(version, target)
    expected = {path, receipt(path)}
    if set(folder.iterdir()) != expected or any(p.is_symlink() or not p.is_file() for p in expected):
        raise ValueError(f"unexpected package inventory in {folder}")
    data = path.read_bytes()
    check_digest(path.name, data, receipt(path).read_text(encoding="ascii").strip())
    image = unpack(path, f"wsnet-{version}-{target}/{executable(target)}")
    check_target(image, target)
    if not core or core not in image:
        raise ValueError(f"{target} does not contain the expected WASM")
    return data


def collect(artifacts, out, version, bindings_sha, core_sha):
    bundle = artifacts / "wasm-bindings" / "wasm-bindings.tar.gz"
    check_bundle(bundle, bindings_sha)
    with tarfile.open(bundle, "r:gz") as archive:
        core = archive.extractfile(f"web/portal/pkg-web/{CORE}").read()
    check_digest(CORE, core, core_sha)

    folders = {target: artifacts / f"wsnet-{target}" for target in MACHINES}
    if set(artifacts.glob("wsnet-*")) != set(folders.values()):
        raise ValueError("unexpected set of native artifacts")
    out.mkdir()
    for target, folder in folders.items():
        data = verify_download(folder, target, version, core)
        (out / filename(version, target)).write_bytes(data)
    check_inventory(out, version)


if __name__ == "__main__":
    version = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    target = sys.argv[1]
    if target == "--collect":
        collect(Path(sys.argv[2]), Path(sys.argv[3]), version,
                os.environ["WSNET_BINDINGS_SHA256"], os.environ["WSNET_WASM_SHA256"])
    else:
        binary = Path("target") / target / "release" / executable(target)
        core = (PORTAL / "pkg-web" / CORE).read_bytes()
        check_digest(CORE, core, os.environ["WSNET_WASM_SHA256"])
        path = package(binary, target, version, core, Path("packages"))
        print(f"package={path.name} sha256={sha256(path.read_bytes()).hexdigest()} "
              f"image_sha256={sha256(binary.read_bytes()).hexdigest()} core_sha256={sha256(core).hexdigest()}")
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print(f"archive={path.as_posix()}", file=output)
            print(f"binary={binary.as_posix()}", file=output)
