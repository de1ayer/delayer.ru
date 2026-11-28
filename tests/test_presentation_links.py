import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LANG = "ru"
LABEL = "Контакты"
ABOUT_URL = "https://de1ayer.github.io/delayer.ru/about/"
OTHER_URL = "https://de1ayer.github.io/delayer.org/about/"


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.text = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


class PagePresentationTests(unittest.TestCase):
    def parse(self, path):
        parser = PageParser()
        parser.feed(path.read_text(encoding="utf-8"))
        return parser

    def test_root_has_localized_contact_link_without_brand_wordmark(self):
        parser = self.parse(ROOT / "index.html")
        visible_text = " ".join(parser.text)
        self.assertNotRegex(visible_text, r"(?i)DELAYER")
        contact_links = [attrs for tag, attrs in parser.tags if tag == "a" and attrs.get("href") == "about/"]
        self.assertEqual(len(contact_links), 2)
        self.assertEqual(visible_text.count(LABEL), 2)

    def test_contact_language_links_use_confirmed_pages_urls_and_current_language(self):
        parser = self.parse(ROOT / "about" / "index.html")
        html_attrs = next(attrs for tag, attrs in parser.tags if tag == "html")
        self.assertEqual(html_attrs.get("lang"), LANG)
        links = {attrs.get("id"): attrs for tag, attrs in parser.tags if tag == "a" and attrs.get("id") in {"en-link", "ru-link"}}
        self.assertEqual(links["ru-link"].get("href"), ABOUT_URL)
        self.assertEqual(links["en-link"].get("href"), OTHER_URL)
        self.assertEqual(links["ru-link"].get("lang"), "ru")
        self.assertEqual(links["en-link"].get("lang"), "en")
        self.assertEqual(links["ru-link"].get("aria-current"), "page")
        self.assertNotIn("aria-current", links["en-link"])


if __name__ == "__main__":
    unittest.main()
