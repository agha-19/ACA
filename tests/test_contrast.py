import unittest


def luminance(hex_colour):
    channels = [int(hex_colour.lstrip("#")[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast(first, second):
    a, b = sorted((luminance(first), luminance(second)), reverse=True)
    return (a + 0.05) / (b + 0.05)


TEXT_PAIRS = {
    "text on card": ("#212529", "#ffffff"),
    "soft text on card": ("#495057", "#ffffff"),
    "page text on Slate gray": ("#212529", "#e9ecef"),
    "page text on Shadow black": ("#f8f9fa", "#212529"),
    "page text on Slate": ("#212529", "#f8f9fa"),
    "top bar text": ("#212529", "#ffffff"),
    "top bar active item": ("#ffffff", "#0d6efd"),
    "button": ("#ffffff", "#0d6efd"),
    "button hover": ("#ffffff", "#0b5ed7"),
    "link and AI text on card": ("#0a58ca", "#ffffff"),
    "AI text on hatch": ("#ffffff", "#6f42c1"),
    "severity Low": ("#ffffff", "#198754"),
    "severity Medium": ("#000000", "#ffc107"),
    "severity High": ("#ffffff", "#b54700"),
    "severity Critical": ("#ffffff", "#dc3545"),
    "empty ribbon cell": ("#495057", "#f8f9fa"),
    "upload box": ("#212529", "#f8f9fa"),
    "reference chip": ("#212529", "#e9ecef"),
}


class ContrastTests(unittest.TestCase):
    def test_every_text_pair_is_readable(self):
        for name, (foreground, background) in TEXT_PAIRS.items():
            with self.subTest(pair=name):
                self.assertGreaterEqual(contrast(foreground, background), 4.5, f"{name}: {contrast(foreground, background):.2f}")


if __name__ == "__main__":
    unittest.main()
