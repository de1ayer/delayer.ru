"""Build compact annual Patchkite assets from a pinned CVE List V5 release."""
import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from tools.normalize import build_year_asset, normalize_record


def build(input_root, output_root, *, snapshot_date, source_tag, end_year=None):
    input_root, output_root = Path(input_root), Path(output_root)
    end_year = end_year or int(snapshot_date[:4])
    years = {}
    skipped = Counter()
    errors = []
    for path in sorted(input_root.rglob("CVE-*.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
            metadata = record.get("cveMetadata", {})
            if metadata.get("state") != "PUBLISHED":
                skipped[metadata.get("state", "missing-state")] += 1
                continue
            item = normalize_record(record, snapshot_date=snapshot_date, source_tag=source_tag)
            if item["year"] < 1999 or item["year"] > end_year:
                skipped["out-of-range"] += 1
                continue
            years.setdefault(item["year"], []).append(item)
        except Exception as exc:
            errors.append(f"{path}: {exc}")
    if errors:
        raise ValueError("input validation failed:\n" + "\n".join(errors[:20]))

    baseline_total = len(years.get(2022, []))
    if baseline_total == 0:
        raise ValueError("reference year 2022 missing from source snapshot")
    index = {"schemaVersion": 1, "provenance": {"registry": "CVE List V5", "sourceTag": source_tag, "snapshotDate": snapshot_date}, "rateFormula": "max(1, round-half-up(24 * yearPublished / 2022Published))", "baselineYear": 2022, "baselinePublished": baseline_total, "years": []}
    for year in sorted(years):
        records = years[year]
        counts = Counter("unscored" if item["cvss"] is None else "critical" if item["cvss"]["score"] >= 9 else "high" if item["cvss"]["score"] >= 7 else "medium" if item["cvss"]["score"] >= 4 else "low" for item in records)
        output = output_root / f"{year}.json"
        build_year_asset(records, output, year=year, snapshot_date=snapshot_date, source_tag=source_tag, incomplete=(year == end_year))
        event_count = max(1, int(24 * len(records) / baseline_total + 0.5))
        asset_bytes = output.read_bytes()
        index["years"].append({"year": year, "file": output.name, "sha256": hashlib.sha256(asset_bytes).hexdigest(), "totalPublished": len(records), "scored": len(records) - counts["unscored"], "unscored": counts["unscored"], "cvssBands": {key: counts[key] for key in ("critical", "high", "medium", "low")}, "supercritical95Plus": sum(1 for item in records if item["cvss"] and item["cvss"]["score"] >= 9.5), "eventsPerWave": event_count, "averageEventsPerSecond": round(event_count / 60, 3), "incompleteYear": year == end_year})
    output_root.mkdir(parents=True, exist_ok=True)
    (output_root / "index.json").write_text(json.dumps(index, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")
    return index, skipped


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="unpacked CVE List V5 cves/ directory")
    parser.add_argument("--output", default="assets/cve")
    parser.add_argument("--snapshot-date", required=True, help="YYYY-MM-DD source cutoff date")
    parser.add_argument("--source-tag", required=True, help="immutable CVE List V5 release tag")
    parser.add_argument("--end-year", type=int, help="latest covered year; defaults to snapshot year")
    args = parser.parse_args()
    index, skipped = build(args.input, args.output, snapshot_date=args.snapshot_date, source_tag=args.source_tag, end_year=args.end_year)
    print(json.dumps({"years": len(index["years"]), "records": sum(y["totalPublished"] for y in index["years"]), "skipped": dict(skipped)}, sort_keys=True))


if __name__ == "__main__":
    main()
