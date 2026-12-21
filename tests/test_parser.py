"""Tests for logdet.parser."""

import sys
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from logdet.parser import (  # noqa: E402
    detect_format,
    format_malformed_warning,
    parse_apache,
    parse_file,
    parse_generic,
    parse_json,
    parse_lines,
)

ROOT = Path(__file__).resolve().parents[1]

APACHE_COMBINED = (
    '127.0.0.1 - - [10/Oct/2024:13:55:36 +0000] "GET /index.html HTTP/1.1" '
    '200 512 "-" "curl/8.4.0" 0.021'
)
APACHE_COMMON = (
    '10.1.2.3 - frank [10/Oct/2024:13:55:36 -0700] "POST /api/login HTTP/1.0" 401 88'
)
JSON_LINE = (
    '{"timestamp": "2024-10-10T13:55:36Z", "level": "ERROR", "status": 500, '
    '"ip": "10.0.0.1", "path": "/api/orders", "message": "db timeout", '
    '"latency_ms": 812.5}'
)
GENERIC_LINE = "2024-10-10 13:55:36,123 ERROR [db] connection refused"


class ApacheTests(unittest.TestCase):
    def test_combined_fields(self):
        record = parse_apache(APACHE_COMBINED)
        self.assertIsNotNone(record)
        self.assertEqual(record.ts, datetime(2024, 10, 10, 13, 55, 36))
        self.assertEqual(record.status, 200)
        self.assertEqual(record.ip, "127.0.0.1")
        self.assertEqual(record.path, "/index.html")
        self.assertAlmostEqual(record.latency_ms, 21.0)
        self.assertIsNone(record.level)

    def test_common_log_timezone_is_normalized_to_utc(self):
        record = parse_apache(APACHE_COMMON)
        self.assertIsNotNone(record)
        # 13:55:36 at -0700 is 20:55:36 UTC
        self.assertEqual(record.ts, datetime(2024, 10, 10, 20, 55, 36))
        self.assertEqual(record.status, 401)
        self.assertEqual(record.path, "/api/login")
        self.assertIsNone(record.latency_ms)

    def test_5xx_is_tagged_as_error_level(self):
        line = (
            '10.0.0.1 - - [10/Oct/2024:13:55:36 +0000] '
            '"GET /api/x HTTP/1.1" 503 12 "-" "curl/8.4.0"'
        )
        record = parse_apache(line)
        self.assertEqual(record.status, 503)
        self.assertEqual(record.level, "ERROR")

    def test_rejects_unrelated_line(self):
        self.assertIsNone(parse_apache(JSON_LINE))
        self.assertIsNone(parse_apache(GENERIC_LINE))
        self.assertIsNone(parse_apache("hello world"))


class JsonTests(unittest.TestCase):
    def test_fields(self):
        record = parse_json(JSON_LINE)
        self.assertIsNotNone(record)
        self.assertEqual(record.ts, datetime(2024, 10, 10, 13, 55, 36))
        self.assertEqual(record.level, "ERROR")
        self.assertEqual(record.status, 500)
        self.assertEqual(record.ip, "10.0.0.1")
        self.assertEqual(record.path, "/api/orders")
        self.assertEqual(record.message, "db timeout")
        self.assertAlmostEqual(record.latency_ms, 812.5)

    def test_key_aliases_and_seconds_latency(self):
        line = (
            '{"ts": "10/Oct/2024:13:55:36 +0000", "severity": "warning", '
            '"status_code": "503", "remote_addr": "1.2.3.4", '
            '"request": "GET /x HTTP/1.1", "msg": "boom", "response_time": 0.25}'
        )
        record = parse_json(line)
        self.assertIsNotNone(record)
        self.assertEqual(record.ts, datetime(2024, 10, 10, 13, 55, 36))
        self.assertEqual(record.level, "WARN")
        self.assertEqual(record.status, 503)
        self.assertEqual(record.ip, "1.2.3.4")
        self.assertEqual(record.path, "/x")
        self.assertEqual(record.message, "boom")
        self.assertAlmostEqual(record.latency_ms, 250.0)

    def test_epoch_timestamps(self):
        seconds = parse_json('{"timestamp": 1700000000, "message": "epoch"}')
        millis = parse_json('{"timestamp": 1700000000000, "message": "epoch"}')
        expected = datetime(2023, 11, 14, 22, 13, 20)
        self.assertEqual(seconds.ts, expected)
        self.assertEqual(millis.ts, expected)

    def test_rejects_non_objects_and_unknown_shapes(self):
        self.assertIsNone(parse_json('{"broken": '))
        self.assertIsNone(parse_json("[1, 2, 3]"))
        self.assertIsNone(parse_json('{"foo": "bar"}'))
        self.assertIsNone(parse_json(APACHE_COMBINED))


class GenericTests(unittest.TestCase):
    def test_fields(self):
        record = parse_generic(GENERIC_LINE)
        self.assertIsNotNone(record)
        self.assertEqual(record.ts, datetime(2024, 10, 10, 13, 55, 36, 123000))
        self.assertEqual(record.level, "ERROR")
        self.assertEqual(record.message, "connection refused")

    def test_bracket_and_iso_forms(self):
        record = parse_generic("2024-10-10T13:55:36Z [WARN] disk almost full")
        self.assertEqual(record.level, "WARN")
        self.assertEqual(record.ts, datetime(2024, 10, 10, 13, 55, 36))
        self.assertEqual(record.message, "disk almost full")

    def test_unknown_level_is_not_parsed(self):
        self.assertIsNone(parse_generic("2024-10-10 13:55:36 BANANA hello"))
        self.assertIsNone(parse_generic("no timestamp here"))

    def test_level_alias(self):
        record = parse_generic("2024-10-10 13:55:36 warning low disk")
        self.assertEqual(record.level, "WARN")


class ParseLinesTests(unittest.TestCase):
    def test_malformed_lines_are_counted(self):
        lines = [
            APACHE_COMBINED,           # line 1 - ok
            "this is not a log line",  # line 2 - malformed
            "",                        # line 3 - blank, silently skipped
            JSON_LINE,                 # line 4 - ok
            GENERIC_LINE,              # line 5 - ok
            "2024-13-45 99:99:99 ???",  # line 6 - malformed
        ]
        result = parse_lines(lines)
        self.assertEqual(len(result.records), 3)
        self.assertEqual(result.malformed_count, 2)
        self.assertEqual([lineno for lineno, _ in result.malformed], [2, 6])
        self.assertEqual(result.formats, {"apache": 1, "json": 1, "generic": 1})
        self.assertEqual(result.format_summary(), "apache: 1, generic: 1, json: 1")

    def test_malformed_warning_text(self):
        result = parse_lines(["nope", "still nope"])
        warning = format_malformed_warning(result)
        self.assertIn("skipped 2 malformed line(s)", warning)

    def test_no_warning_without_malformed_lines(self):
        result = parse_lines([APACHE_COMBINED])
        self.assertEqual(format_malformed_warning(result), "")

    def test_detect_format(self):
        self.assertEqual(detect_format([APACHE_COMBINED, APACHE_COMMON]), "apache")
        self.assertEqual(detect_format([JSON_LINE]), "json")
        self.assertEqual(detect_format([GENERIC_LINE]), "generic")
        self.assertEqual(detect_format(["nothing", "to", "see"]), "unknown")


class ExampleFileTests(unittest.TestCase):
    def test_access_log(self):
        result = parse_file(ROOT / "examples" / "access.log")
        self.assertEqual(result.malformed_count, 0)
        self.assertEqual(result.formats, {"apache": len(result.records)})
        self.assertGreater(len(result.records), 150)
        self.assertTrue(all(record.ts is not None for record in result.records))

    def test_app_jsonl(self):
        result = parse_file(ROOT / "examples" / "app.jsonl")
        self.assertEqual(result.formats, {"json": len(result.records)})
        self.assertEqual(result.malformed_count, 2)

    def test_missing_file_raises(self):
        with self.assertRaises(OSError):
            parse_file(ROOT / "examples" / "does-not-exist.log")


if __name__ == "__main__":
    unittest.main()
