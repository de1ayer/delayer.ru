import json
import tempfile
import unittest
from pathlib import Path

from tools.normalize import normalize_record, build_year_asset


class NormalizeTests(unittest.TestCase):
    def setUp(self):
        self.record = {
            "cveMetadata": {"cveId": "CVE-2022-12345", "datePublished": "2022-04-05T12:00:00.000Z", "state": "PUBLISHED"},
            "containers": {"cna": {"providerMetadata": {"shortName": "test-cna"}, "metrics": [{"cvssV3_1": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}
        }

    def test_normalizes_cve_v5_metrics_and_publication(self):
        actual = normalize_record(self.record, snapshot_date="2026-11-28", source_tag="test-tag")
        self.assertEqual(actual, {
            "id": "CVE-2022-12345", "year": 2022, "published": "2022-04-05",
            "cvss": {"score": 9.8, "version": "3.1", "severity": "CRITICAL", "source": "CVE CNA: test-cna"}
        })

    def test_cvss_version_priority_applies_across_separate_metric_entries(self):
        self.record['containers']['cna']['metrics'] = [
            {'cvssV2_0': {'version': '2.0', 'baseScore': 5.0}},
            {'cvssV3_1': {'version': '3.1', 'baseScore': 7.5}},
            {'cvssV4_0': {'version': '4.0', 'baseScore': 8.1}},
        ]
        actual = normalize_record(self.record, snapshot_date='2026-11-28', source_tag='test-tag')
        self.assertEqual(actual['cvss']['version'], '4.0')
        self.assertEqual(actual['cvss']['score'], 8.1)

    def test_missing_score_is_explicit_null(self):
        record = json.loads(json.dumps(self.record))
        record["containers"]["cna"]["metrics"] = []
        self.assertIsNone(normalize_record(record, snapshot_date="2026-11-28", source_tag="test-tag")["cvss"])

    def test_accepts_legacy_cross_year_publication_date_but_rejects_invalid_score(self):
        record = json.loads(json.dumps(self.record))
        record["cveMetadata"]["datePublished"] = "2023-04-05T12:00:00Z"
        self.assertEqual(normalize_record(record, snapshot_date="2026-11-28", source_tag="test-tag")["year"], 2022)
        record["cveMetadata"]["datePublished"] = "not-a-date"
        with self.assertRaises(ValueError):
            normalize_record(record, snapshot_date="2026-11-28", source_tag="test-tag")
        record["cveMetadata"]["datePublished"] = "2022-04-05T12:00:00Z"
        record["containers"]["cna"]["metrics"][0]["cvssV3_1"]["baseScore"] = 10.1
        with self.assertRaises(ValueError):
            normalize_record(record, snapshot_date="2026-11-28", source_tag="test-tag")

    def test_asset_is_sorted_and_deduplicated(self):
        one = normalize_record(self.record, snapshot_date="2026-11-28", source_tag="test-tag")
        other = dict(one, id="CVE-2022-00001")
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "2022.json"
            build_year_asset([one, other], out, year=2022, snapshot_date="2026-11-28", source_tag="test-tag", incomplete=False)
            payload = json.loads(out.read_text())
            self.assertEqual([r["id"] for r in payload["records"]], ["CVE-2022-00001", "CVE-2022-12345"])
            with self.assertRaises(ValueError):
                build_year_asset([one, one], out, year=2022, snapshot_date="2026-11-28", source_tag="test-tag", incomplete=False)


if __name__ == "__main__":
    unittest.main()
