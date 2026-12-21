"""Tests for logdet.report."""

import csv
import json
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from logdet.anomaly import Anomaly  # noqa: E402
from logdet.parser import LogRecord  # noqa: E402
from logdet.report import (  # noqa: E402
    CSV_FIELDS,
    build_json,
    render_markdown,
    write_csv,
)
from logdet.stats import summarize  # noqa: E402

GENERATED_AT = datetime(2024, 10, 10, 13, 0, 0)
RECORDS = [
    LogRecord(ts=datetime(2024, 10, 10, 12, 0, 5), status=200, ip="1.1.1.1",
              path="/a", message="GET /a -> 200", latency_ms=10.0),
    LogRecord(ts=datetime(2024, 10, 10, 12, 0, 9), status=500, ip="1.1.1.1",
              path="/b", message="GET /b -> 500", latency_ms=90.0),
    LogRecord(ts=datetime(2024, 10, 10, 12, 1, 2), status=404, ip="2.2.2.2",
              path="/a", message="GET /a -> 404"),
]
ANOMALIES = [
    Anomaly(
        kind="zscore",
        metric="requests",
        ts=datetime(2024, 10, 10, 12, 1),
        value=12.0,
        score=5.5,
        detail="requests 12 vs rolling mean 2.00 (std 1.80, z=5.55)",
    ),
    Anomaly(
        kind="burst",
        metric="5xx",
        ts=datetime(2024, 10, 10, 12, 0, 9),
        value=4.0,
        score=1.333,
        detail="4 server errors (500) between 12:00:09 and 12:00:40",
    ),
]


class MarkdownTests(unittest.TestCase):
    def test_sections(self):
        markdown = render_markdown(
            summarize(RECORDS),
            ANOMALIES,
            source="access.log",
            formats={"apache": 3},
            malformed=1,
            settings={"window": 30, "threshold": 3.0},
            generated_at=GENERATED_AT,
        )
        for heading in (
            "# Log Anomaly Report",
            "## Summary",
            "## Status distribution",
            "## Top request paths",
            "## Top client IPs",
            "## Anomalies",
            "### Rolling z-score",
            "### Bursts",
            "## Detection settings",
            "## Notes",
        ):
            self.assertIn(heading, markdown)
        self.assertIn("**2 anomalies detected.**", markdown)
        self.assertIn("| Malformed lines skipped | 1 |", markdown)
        self.assertIn("| Formats detected | apache: 3 |", markdown)
        self.assertIn("| 500 | 1 |", markdown)
        self.assertIn("2024-10-10 13:00:00 UTC", markdown)

    def test_no_anomalies(self):
        markdown = render_markdown(summarize(RECORDS), [], generated_at=GENERATED_AT)
        self.assertIn("_No anomalies detected._", markdown)
        self.assertNotIn("### Rolling z-score", markdown)

    def test_empty_log(self):
        markdown = render_markdown(summarize([]), [], generated_at=GENERATED_AT)
        self.assertIn("_No HTTP status codes found in this log._", markdown)
        self.assertIn("_No request paths found in this log._", markdown)
        self.assertIn("n/a (no latency field)", markdown)

    def test_pipes_in_details_are_escaped(self):
        anomaly = Anomaly(
            kind="burst", metric="ip", ts=GENERATED_AT, value=1, score=1.0,
            detail="a | b",
        )
        markdown = render_markdown(summarize(RECORDS), [anomaly], generated_at=GENERATED_AT)
        self.assertIn("a \\| b", markdown)


class CsvTests(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "anomalies.csv"
            write_csv(path, ANOMALIES)
            with open(path, newline="", encoding="utf-8") as handle:
                reader = csv.DictReader(handle)
                rows = list(reader)
            self.assertEqual(reader.fieldnames, list(CSV_FIELDS))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["kind"], "zscore")
            self.assertEqual(rows[0]["metric"], "requests")
            self.assertEqual(rows[0]["value"], "12")
            self.assertEqual(rows[0]["score"], "5.500")
            self.assertEqual(rows[1]["kind"], "burst")

    def test_header_only_without_anomalies(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.csv"
            write_csv(path, [])
            lines = path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(lines, [",".join(CSV_FIELDS)])


class JsonTests(unittest.TestCase):
    def test_payload(self):
        payload = json.loads(
            build_json(
                summarize(RECORDS),
                ANOMALIES,
                source="access.log",
                formats={"apache": 3},
                malformed=0,
                settings={"window": 15},
                generated_at=GENERATED_AT,
            )
        )
        self.assertEqual(payload["source"], "access.log")
        self.assertEqual(payload["anomaly_count"], 2)
        self.assertEqual(payload["settings"]["window"], 15)
        self.assertEqual(payload["settings"]["threshold"], 3.0)  # default kept
        self.assertEqual(payload["summary"]["records"], 3)
        self.assertEqual(payload["anomalies"][0]["kind"], "zscore")
        self.assertEqual(payload["generated_at"], "2024-10-10 13:00:00")


if __name__ == "__main__":
    unittest.main()
