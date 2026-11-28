"""Offline CVE List V5 normalization tools."""

import json
import re
from datetime import date
from pathlib import Path

CVE_ID = re.compile(r"^CVE-(\d{4})-(\d{4,})$")
METRIC_KEYS = ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")


def normalize_record(record, *, snapshot_date, source_tag):
    meta = record.get("cveMetadata", {})
    cve_id = meta.get("cveId", "")
    match = CVE_ID.fullmatch(cve_id)
    if not match:
        raise ValueError(f"invalid CVE ID: {cve_id!r}")
    year = int(match.group(1))
    published = meta.get("datePublished")
    if not published:
        raise ValueError(f"missing publication date for {cve_id}")
    try:
        published_day = date.fromisoformat(published[:10])
        snapshot_day = date.fromisoformat(snapshot_date)
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid publication or snapshot date") from exc
    if published_day > snapshot_day:
        raise ValueError(f"publication date after snapshot for {cve_id}")
    if meta.get("state") != "PUBLISHED":
        raise ValueError(f"record is not PUBLISHED: {cve_id}")
    chosen = None
    containers = record.get("containers", {})
    for container_name, container in (("CVE CNA", containers.get("cna", {})),):
        for metric in container.get("metrics", []):
            for key in METRIC_KEYS:
                data = metric.get(key)
                if data:
                    score = data.get("baseScore")
                    version = data.get("version")
                    if not isinstance(score, (int, float)) or not 0 <= score <= 10:
                        raise ValueError(f"invalid CVSS score for {cve_id}: {score!r}")
                    if not isinstance(version, str):
                        raise ValueError(f"missing CVSS version for {cve_id}")
                    severity = data.get("baseSeverity")
                    provider = container.get("providerMetadata", {}).get("shortName")
                    source = f"CVE CNA: {provider}" if provider else container_name
                    chosen = {"score": score, "version": version, "severity": severity, "source": source}
                    break
            if chosen:
                break
        if chosen:
            break
    return {"id": cve_id, "year": year, "published": published_day.isoformat(), "cvss": chosen}


def build_year_asset(records, output, *, year, snapshot_date, source_tag, incomplete):
    ids = [item["id"] for item in records]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate CVE IDs in input")
    if any(item["year"] != year for item in records):
        raise ValueError("record year differs from asset year")
    sorted_records = sorted(records, key=lambda item: item["id"])
    payload = {
        "schemaVersion": 1,
        "provenance": {"registry": "CVE List V5", "sourceTag": source_tag, "snapshotDate": snapshot_date},
        "year": year,
        "incompleteYear": bool(incomplete),
        "totalPublished": len(sorted_records),
        "records": sorted_records,
    }
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    Path(output).write_text(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    return payload
