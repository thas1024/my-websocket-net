#!/usr/bin/env python3
"""Replace only pkg/engine.wasm inside the published disguised-extension zip.

C1/C2 changed the browser side only in the wasm core (the wasm-bindgen glue
`wsnet_web.js` is byte-identical in 97bddb1); the JS edits were comments only.
Keeping the other 15 members byte-for-byte avoids dragging a different
terser/acorn toolchain into a production download that cannot be tested on the
Mac from this host.

Usage: python3 tmp/p0-1/repack.py <current.zip> <new.wasm> <out.zip>
"""
import hashlib
import sys
import zipfile

TARGET = "pkg/engine.wasm"


def md5(data):
    return hashlib.md5(data).hexdigest()


def main():
    src, wasm_path, dst = sys.argv[1:4]
    with open(wasm_path, "rb") as handle:
        new_wasm = handle.read()

    seen = []
    with zipfile.ZipFile(src, "r") as zin, zipfile.ZipFile(dst, "w") as zout:
        for info in zin.infolist():
            data = new_wasm if info.filename == TARGET else zin.read(info)
            kept = zipfile.ZipInfo(info.filename, date_time=info.date_time)
            kept.compress_type = info.compress_type
            kept.external_attr = info.external_attr
            kept.internal_attr = info.internal_attr
            kept.create_system = info.create_system
            kept.comment = info.comment
            zout.writestr(kept, data)
            seen.append((info.filename, info.CRC, md5(data)))

    assert TARGET in [name for name, _, _ in seen], "engine.wasm missing from source zip"
    with zipfile.ZipFile(src, "r") as zin:
        old = {i.filename: zin.read(i) for i in zin.infolist()}
    with zipfile.ZipFile(dst, "r") as zout:
        new = {i.filename: zout.read(i) for i in zout.infolist()}

    assert old.keys() == new.keys(), "member list changed"
    changed = [name for name in old if old[name] != new[name]]
    assert changed == [TARGET], f"unexpected member changes: {changed}"
    assert md5(new[TARGET]) == md5(new_wasm), "wasm mismatch"

    print(f"members          : {len(new)}")
    print(f"changed members  : {changed}")
    print(f"new engine.wasm  : {len(new_wasm)} B  md5 {md5(new_wasm)}")
    print(f"out zip          : {dst}")


if __name__ == "__main__":
    main()
