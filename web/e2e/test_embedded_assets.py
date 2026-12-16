"""Negative controls for the CI bindings and standard Hub extension download."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest
import warnings
from zipfile import ZipFile

from check_bindings import FILES, check_bundle
from lib.check_assets import EXTENSION, EXT_FILES, check_zip


def make_zip(names, changed=None):
    data = BytesIO()
    with ZipFile(data, "w") as archive:
        for name in names:
            payload = (EXTENSION / name).read_bytes()
            archive.writestr(name, payload + b" " if name == changed else payload)
    return data.getvalue()


class BindingChecks(unittest.TestCase):
    def check_archive(self, names, expected=None, first_type=tarfile.REGTYPE, size=1):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "bindings.tar.gz"
            with tarfile.open(path, "w:gz") as archive:
                for name in names:
                    entry = tarfile.TarInfo(name)
                    if name == FILES[0]:
                        entry.type = first_type
                    entry.size = size if entry.isfile() else 0
                    archive.addfile(entry, BytesIO(b"x" * size))
            check_bundle(path, expected or sha256(path.read_bytes()).hexdigest())

    def test_complete(self):
        self.check_archive(FILES)

    def test_missing_even_when_tracked_copy_exists(self):
        with self.assertRaisesRegex(ValueError, "missing .*web/portal/pkg-web/wsnet_web.js"):
            self.check_archive(FILES[1:])

    def test_duplicate(self):
        with self.assertRaisesRegex(ValueError, "extra .*web/portal/pkg-web/wsnet_web.js"):
            self.check_archive((*FILES, FILES[0]))

    def test_extra(self):
        with self.assertRaisesRegex(ValueError, "extra .*unexpected.js"):
            self.check_archive((*FILES, "unexpected.js"))

    def test_empty(self):
        with self.assertRaisesRegex(ValueError, "invalid binding entry"):
            self.check_archive(FILES, size=0)

    def test_symlink(self):
        with self.assertRaisesRegex(ValueError, "invalid binding entry"):
            self.check_archive(FILES, first_type=tarfile.SYMTYPE)

    def test_wrong_digest(self):
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.check_archive(FILES, "0" * 64)


class ArchiveChecks(unittest.TestCase):
    def test_complete(self):
        check_zip(make_zip(EXT_FILES))

    def test_missing(self):
        with self.assertRaisesRegex(ValueError, "unexpected extension ZIP entries"):
            check_zip(make_zip(EXT_FILES[1:]))

    def test_duplicate(self):
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", "Duplicate name:", UserWarning)
            data = make_zip((*EXT_FILES, EXT_FILES[0]))
        with self.assertRaisesRegex(ValueError, "unexpected extension ZIP entries"):
            check_zip(data)

    def test_changed_with_valid_crc(self):
        with self.assertRaisesRegex(ValueError, "background.js SHA-256"):
            check_zip(make_zip(EXT_FILES, changed="background.js"))


if __name__ == "__main__":
    unittest.main()
