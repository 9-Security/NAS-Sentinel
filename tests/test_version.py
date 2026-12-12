"""
Release-version consistency checks.

server.py's __version__ is the single source of truth. These tests read it
with ast (no import, so server.py's import-time side effects never run) and
fail CI if it is not SemVer or drifts from the newest release in CHANGELOG.md.
"""
import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SERVER_PY = REPO_ROOT / "nas-sentinel" / "server.py"
CHANGELOG = REPO_ROOT / "CHANGELOG.md"

# SemVer 2.0.0 core with optional pre-release / build metadata.
SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
RELEASE_HEADING_RE = re.compile(r"^## \[(?P<version>[^\]]+)\] - (?P<date>\d{4}-\d{2}-\d{2})\s*$", re.MULTILINE)


def read_server_version() -> str:
    tree = ast.parse(SERVER_PY.read_text(encoding="utf-8"), filename=str(SERVER_PY))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "__version__" for t in node.targets
        ):
            value = node.value
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                return value.value
            raise AssertionError("__version__ must be a plain string literal")
    raise AssertionError("__version__ not found at module level in server.py")


class VersionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.version = read_server_version()
        cls.changelog = CHANGELOG.read_text(encoding="utf-8")

    def test_version_is_semver(self):
        self.assertRegex(self.version, SEMVER_RE)

    def test_changelog_keeps_unreleased_section_first(self):
        headings = re.findall(r"^## \[([^\]]+)\]", self.changelog, re.MULTILINE)
        self.assertTrue(headings, "CHANGELOG.md has no '## [...]' sections")
        self.assertEqual(headings[0], "Unreleased")

    def test_newest_release_matches_server_version(self):
        match = RELEASE_HEADING_RE.search(self.changelog)
        self.assertIsNotNone(match, "CHANGELOG.md has no '## [x.y.z] - YYYY-MM-DD' release heading")
        self.assertEqual(
            match.group("version"), self.version,
            "Bump __version__ in nas-sentinel/server.py together with the newest CHANGELOG.md release",
        )

    def test_release_has_compare_link(self):
        self.assertRegex(
            self.changelog,
            re.compile(r"^\[" + re.escape(self.version) + r"\]: https://github\.com/9-Security/NAS-Sentinel/",
                       re.MULTILINE),
        )


if __name__ == "__main__":
    unittest.main()
