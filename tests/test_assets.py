import hashlib
import json
import re
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class BuiltAssetTests(unittest.TestCase):
    def test_year_assets_match_index_counts_hashes_and_records(self):
        index = json.loads((ROOT / 'assets/cve/index.json').read_text())
        self.assertEqual(index['provenance']['registry'], 'CVE List V5')
        self.assertTrue(any(row['year'] == 2022 for row in index['years']))
        self.assertTrue(any(row['incompleteYear'] for row in index['years']))
        for summary in index['years']:
            path = ROOT / 'assets/cve' / summary['file']
            content = path.read_bytes()
            self.assertEqual(hashlib.sha256(content).hexdigest(), summary['sha256'])
            data = json.loads(content)
            self.assertEqual(len(data['records']), summary['totalPublished'])
            ids = [record['id'] for record in data['records']]
            self.assertEqual(ids, sorted(set(ids)))
            for record in data['records']:
                match = re.fullmatch(r'CVE-(\d{4})-\d{4,}', record['id'])
                self.assertIsNotNone(match)
                self.assertEqual(int(match.group(1)), summary['year'])
                self.assertEqual(record['year'], summary['year'])
                self.assertEqual(date.fromisoformat(record['published']).isoformat(), record['published'])
                score = record['cvss']
                if score is not None:
                    self.assertTrue(0 <= score['score'] <= 10)
                    self.assertTrue(score['version'])
                    self.assertTrue(score['source'].startswith('CVE CNA'))

    def test_client_only_fetches_local_cve_assets_and_mobile_layout_is_stacked(self):
        app = (ROOT / 'src/app.mjs').read_text()
        css = (ROOT / 'styles.css').read_text() + (ROOT / 'arcade.css').read_text()
        urls = re.findall(r"fetch\(['\"]([^'\"]+)", app)
        self.assertEqual(urls, ['assets/cve/index.json'])
        self.assertNotRegex(app, r"fetch\([^)]*https?://|fetch\([^)]*(?:nvd\.nist\.gov|cve\.org)")
        self.assertIn("https://www.cve.org/CVERecord?id=", app)
        self.assertIn('assets/cve/${yr}.json', app)
        self.assertIn('@media(max-width:480px)', css)
        self.assertIn('grid-template-columns:1fr', css)
        self.assertIn('contact-placeholder', css)


if __name__ == '__main__':
    unittest.main()
