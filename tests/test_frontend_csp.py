"""
Static regression tests: the dashboard must stay compatible with a strict
script CSP (no 'unsafe-inline'). Fails CI if inline event handlers, inline
<script> blocks or javascript: URLs come back, or if markup references a
UI action that the app.js allowlist registry does not define.
"""
import re
import unittest
from pathlib import Path

from tests import conftest_path  # noqa: F401  (sys.path side effect)
import http_guard

STATIC = Path(__file__).resolve().parents[1] / "nas-sentinel" / "static"
INDEX = (STATIC / "index.html").read_text(encoding="utf-8")
APP_JS = (STATIC / "app.js").read_text(encoding="utf-8")
THEME_JS = STATIC / "theme-init.js"

# on*= as an HTML attribute (whitespace before it), in markup or JS template strings.
INLINE_HANDLER_RE = re.compile(r"""\son[a-z]+\s*=\s*["'\\]""", re.IGNORECASE)
ACTION_ATTR_RE = re.compile(r'\bdata-(?:change-|input-)?action="([^"]+)"')
REGISTRY_RE = re.compile(r"const UI_ACTIONS = Object\.freeze\(\{(.*?)\n\}\);", re.DOTALL)
REGISTRY_KEY_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*:", re.MULTILINE)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


class StrictScriptCspTests(unittest.TestCase):
    def test_csp_disallows_inline_script(self):
        directives = {
            d.split()[0]: d.split()[1:]
            for d in (part.strip() for part in http_guard.CONTENT_SECURITY_POLICY.split(";")) if d
        }
        self.assertEqual(directives.get("script-src"), ["'self'"])
        self.assertEqual(directives.get("script-src-attr"), ["'none'"])
        self.assertNotIn("'unsafe-eval'", http_guard.CONTENT_SECURITY_POLICY)

    def test_no_inline_event_handlers(self):
        for name, text in (("index.html", INDEX), ("app.js", APP_JS)):
            hits = [f"{name}:{_line_of(text, m.start())}: {m.group(0).strip()}" for m in INLINE_HANDLER_RE.finditer(text)]
            with self.subTest(file=name):
                self.assertEqual(hits, [], "inline event handlers are blocked by CSP; use data-action instead")

    def test_no_inline_script_blocks(self):
        for m in re.finditer(r"<script\b([^>]*)>", INDEX, re.IGNORECASE):
            with self.subTest(line=_line_of(INDEX, m.start())):
                self.assertRegex(m.group(1), r'\bsrc\s*=\s*"/[^"]+\.js"', "inline <script> is blocked by CSP")

    def test_no_javascript_urls(self):
        for name, text in (("index.html", INDEX), ("app.js", APP_JS)):
            with self.subTest(file=name):
                self.assertNotRegex(text, r"""(?i)\b(?:href|src|action)\s*=\s*["']\s*javascript:""")

    def test_theme_init_is_external_and_loaded_in_head(self):
        self.assertTrue(THEME_JS.is_file())
        head = INDEX.split("</head>", 1)[0]
        self.assertIn('<script src="/theme-init.js"></script>', head)


class UiActionRegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        m = REGISTRY_RE.search(APP_JS)
        if not m:
            raise AssertionError("UI_ACTIONS registry not found in app.js")
        cls.registry = set(REGISTRY_KEY_RE.findall(m.group(1)))
        cls.used = set(ACTION_ATTR_RE.findall(INDEX)) | set(ACTION_ATTR_RE.findall(APP_JS))

    def test_registry_is_non_trivial(self):
        self.assertGreaterEqual(len(self.registry), 30)

    def test_every_used_action_is_registered(self):
        self.assertEqual(sorted(self.used - self.registry), [],
                         "markup references actions missing from UI_ACTIONS")

    def test_no_unused_registry_entries(self):
        self.assertEqual(sorted(self.registry - self.used), [],
                         "UI_ACTIONS has entries no markup uses; remove them")

    def test_dispatch_uses_allowlist_not_window_lookup(self):
        self.assertIn("Object.prototype.hasOwnProperty.call(UI_ACTIONS, name)", APP_JS)
        self.assertNotRegex(APP_JS, r"window\[\s*(?:name|action|el\.)")


if __name__ == "__main__":
    unittest.main()
