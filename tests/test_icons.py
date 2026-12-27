import re
import unittest
from tests.helpers import ROOT
from dashboard.icon_shapes import ICON_SHAPES


class IconTests(unittest.TestCase):
    def test_every_icon_used_in_the_code_exists_and_has_css(self):
        css = (ROOT / "dashboard" / "assets" / "icons.css").read_text(encoding="utf-8")
        used = set()
        for path in (ROOT / "dashboard").glob("*.py"):
            text = path.read_text(encoding="utf-8")
            used |= set(re.findall(r'icon\("([a-z]+)"\)', text))                    # icon("chain")
            used |= set(re.findall(r'_section\("[^"]+", "([a-z]+)"\)', text))         # _section("Timeline", "timeline")
            used |= set(re.findall(r'\("/[a-z]*", "[A-Za-z ]+", "([a-z]+)"\)', text))  # PAGES entries
        self.assertTrue(used)
        for name in used | set(ICON_SHAPES):
            self.assertIn(name, ICON_SHAPES, name)
            self.assertIn(f".icon-{name} ", css, name)

    def test_colour_slots_exist_for_all_sections(self):
        css = (ROOT / "dashboard" / "assets" / "soc.css").read_text(encoding="utf-8")
        for slot in ("--bg", "--text-on-bg", "--card", "--text", "--nav-bg", "--action", "--link", "--forecast", "--low", "--medium", "--high", "--critical",
                     "--low-text", "--critical-text", "--icon-blue"):
            self.assertIn(slot + ":", css)
        for background in ("shadow", "slate-gray", "slate"):
            self.assertIn(f'html[data-bg="{background}"]', css)

    def test_palette_only_uses_the_supplied_colours(self):
        css = (ROOT / "dashboard" / "assets" / "soc.css").read_text(encoding="utf-8").lower()
        theme = (ROOT / "dashboard" / "theme.py").read_text(encoding="utf-8").lower()
        allowed = {'000000', '0a58ca', '0b5ed7', '0d6efd', '198754', '212529', '6c757d', '6f42c1',
                   'b54700', 'b6d4fe', 'ced4da', 'dc3545', 'dee2e6', 'e2d9f3', 'e9ecef', 'f1f3f5',
                   'f8f9fa', 'ffc107', 'ffffff'}
        for text in (css, theme):
            found = set(re.findall(r"#([0-9a-f]{6})\b", text))
            self.assertFalse(found - allowed, found - allowed)


if __name__ == "__main__":
    unittest.main()
