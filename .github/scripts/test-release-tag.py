"""Test release identity using only temporary local Git repositories."""

import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

CHECK = Path(__file__).resolve().with_name("check-release-tag.sh")


def git(repo, *args):
    return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()


class ReleaseTag(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = self.root / "build"
        self.repo.mkdir()
        git(self.repo, "init", "-q")
        git(self.repo, "config", "user.email", "test@example.invalid")
        git(self.repo, "config", "user.name", "Test")
        self.manifest = self.repo / "Cargo.toml"
        self.manifest.write_text('[workspace.package]\nversion = "1.2.3"\n')
        git(self.repo, "add", "Cargo.toml")
        for name in ("old", "current"):
            git(self.repo, "commit", "-qm", name, "--allow-empty")
            git(self.repo, "tag", name)
            git(self.repo, "tag", "-a", f"{name}-annotated", "-m", name)
        git(self.repo, "tag", "-a", "v1.2.3", "-m", "matching version")
        git(self.repo, "tag", "v1.2.2")
        git(self.root, "clone", "-q", "--bare", "build", "origin.git")
        git(self.repo, "remote", "add", "origin", str(self.root / "origin.git"))
        self.commit = git(self.repo, "rev-parse", "HEAD")
        self.output = self.root / "output"

    def check(self, name, expected, event="workflow_dispatch", sha=None):
        self.output.write_text("")
        result = subprocess.run(
            ["bash", str(CHECK), name], cwd=self.repo, capture_output=True, text=True,
            env=dict(os.environ, GITHUB_OUTPUT=str(self.output), GITHUB_EVENT_NAME=event,
                     GITHUB_SHA=sha or self.commit, GIT_ALLOW_PROTOCOL="file"),
        )
        self.assertEqual(result.returncode == 0, expected, (name, result.stderr))
        self.assertEqual(self.output.read_text(), f"commit={self.commit}\n" if expected else "")

    def test_existing_remote_tags(self):
        # Stale checkout tags must not override the remote.
        git(self.repo, "tag", "-f", "old", "HEAD")
        for suffix in ("", "-annotated"):
            self.check("current" + suffix, True)
            self.check("current" + suffix, True, event="push")
            self.check("old" + suffix, False)

    def test_new_tag_requires_manual_dispatch(self):
        self.check("new", True)
        self.check("new", False, event="push")
        self.check("new", False, sha=git(self.repo, "rev-parse", "HEAD~1"))
        self.check("refs/tags/old", False)
        self.check("new\\nbad", False)
        git(self.repo, "remote", "remove", "origin")
        self.check("new", False)

    def test_version_labels_match_built_manifest(self):
        self.manifest.write_text('[workspace.package]\nversion = "1.2.2"\n')
        self.check("v1.2.3", True, event="push")
        self.check("v1.2.2", False, event="push")
        self.check("1.2.3", True)
        self.check("1.2.4", False)
        self.check("v1.2.3-rc.1", False)
        self.check("v-dev-20261219000000", True)


if __name__ == "__main__":
    unittest.main()
