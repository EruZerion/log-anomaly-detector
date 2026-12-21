"""Tests for logdet.stats."""

import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from logdet.parser import LogRecord  # noqa: E402
from logdet import stats  # noqa: E402

T0 = datetime(2024, 10, 10, 12, 0, 10)
T1 = datetime(2024, 10, 10, 12, 0, 40)
T2 = datetime(2024, 10, 10, 12, 1, 5)


def rec(ts, status=None, level=None, path=None, ip=None, latency=None):
    return LogRecord(
        ts=ts,
        status=status,
        level=level,
        path=path,
        ip=ip,
        latency_ms=latency,
        message="test",
    )


class ErrorTests(unittest.TestCase):
    def test_is_error(self):
        self.assertTrue(stats.is_error(rec(T0, status=500)))
        self.assertTrue(stats.is_error(rec(T0, status=503)))
        self.assertTrue(stats.is_error(rec(T0, level="ERROR")))
        self.assertTrue(stats.is_error(rec(T0, level="CRITICAL")))
        self.assertFalse(stats.is_error(rec(T0, status=404)))
        self.assertFalse(stats.is_error(rec(T0, status=200)))
        self.assertFalse(stats.is_error(rec(T0, level="WARN")))

    def test_error_rate(self):
        records = [
            rec(T0, status=200),
            rec(T1, status=500),
            rec(T1, status=404),
            rec(T2, level="ERROR"),
        ]
        self.assertAlmostEqual(stats.error_rate(records), 0.5)
        self.assertEqual(stats.error_rate([]), 0.0)


class SeriesTests(unittest.TestCase):
    def test_per_minute(self):
        records = [
            rec(T0, status=200),
            rec(T1, status=500),
            rec(T2, status=404),
            rec(None, status=200),  # no timestamp -> ignored
        ]
        self.assertEqual(
            stats.per_minute(records),
            {datetime(2024, 10, 10, 12, 0): 2, datetime(2024, 10, 10, 12, 1): 1},
        )
        self.assertEqual(
            stats.per_minute_errors(records),
            {datetime(2024, 10, 10, 12, 0): 1},
        )

    def test_dense_minutes_fills_gaps(self):
        counts = {T0.replace(second=0, microsecond=0): 3,
                  (T0 + timedelta(minutes=3)).replace(second=0, microsecond=0): 1}
        series = stats.dense_minutes(counts)
        self.assertEqual(len(series), 4)
        self.assertEqual([value for _, value in series], [3, 0, 0, 1])
        self.assertEqual(stats.dense_minutes({}), [])

    def test_minute_floor(self):
        self.assertEqual(stats.minute_floor(T0), datetime(2024, 10, 10, 12, 0))


class DistributionTests(unittest.TestCase):
    def test_status_distribution(self):
        records = [
            rec(T0, status=200),
            rec(T0, status=200),
            rec(T0, status=404),
            rec(T0),  # no status -> ignored
        ]
        self.assertEqual(stats.status_distribution(records), {200: 2, 404: 1})

    def test_top_paths_ties_are_alphabetical(self):
        records = [
            rec(T0, path="/b"),
            rec(T0, path="/a"),
            rec(T0, path="/a"),
            rec(T0, path="/c"),
            rec(T0),
        ]
        self.assertEqual(
            stats.top_paths(records), [("/a", 2), ("/b", 1), ("/c", 1)]
        )
        self.assertEqual(stats.top_paths(records, limit=1), [("/a", 2)])

    def test_top_ips(self):
        records = [rec(T0, ip="1.1.1.1"), rec(T0, ip="2.2.2.2"), rec(T0, ip="1.1.1.1")]
        self.assertEqual(stats.top_ips(records), [("1.1.1.1", 2), ("2.2.2.2", 1)])


class PercentileTests(unittest.TestCase):
    def test_linear_interpolation(self):
        values = [1, 2, 3, 4]
        self.assertEqual(stats.percentile(values, 0), 1)
        self.assertEqual(stats.percentile(values, 50), 2.5)
        self.assertAlmostEqual(stats.percentile(values, 95), 3.85)
        self.assertEqual(stats.percentile(values, 100), 4)

    def test_edge_cases(self):
        self.assertIsNone(stats.percentile([], 95))
        self.assertEqual(stats.percentile([7], 95), 7)
        with self.assertRaises(ValueError):
            stats.percentile([1, 2], 101)
        with self.assertRaises(ValueError):
            stats.quantile([1, 2], -0.1)

    def test_p95_latency(self):
        records = [
            rec(T0, latency=10.0),
            rec(T0, latency=20.0),
            rec(T0, latency=30.0),
            rec(T0),  # no latency -> ignored
        ]
        self.assertEqual(stats.latencies(records), [10.0, 20.0, 30.0])
        self.assertAlmostEqual(stats.p95_latency(records), 29.0)
        self.assertIsNone(stats.p95_latency([rec(T0)]))


class SummarizeTests(unittest.TestCase):
    def setUp(self):
        self.records = [
            rec(T0, status=200, path="/a", ip="1.1.1.1", latency=10.0),
            rec(T1, status=500, path="/b", ip="1.1.1.1", latency=20.0),
            rec(T2, status=404, path="/a", ip="2.2.2.2", latency=30.0),
            rec(T2, level="ERROR", path="/a", ip="2.2.2.2"),
        ]
        self.summary = stats.summarize(self.records, top=5)

    def test_counts(self):
        self.assertEqual(self.summary["records"], 4)
        self.assertEqual(self.summary["minutes"], 2)
        self.assertAlmostEqual(self.summary["requests_per_minute_avg"], 2.0)
        self.assertEqual(self.summary["peak_requests_per_minute"], 2)
        self.assertEqual(self.summary["errors"], 2)
        self.assertAlmostEqual(self.summary["error_rate"], 0.5)

    def test_ranges_and_breakdowns(self):
        self.assertEqual(self.summary["first_ts"], T0)
        self.assertEqual(self.summary["last_ts"], T2)
        self.assertEqual(self.summary["status"], {200: 1, 404: 1, 500: 1})
        self.assertEqual(self.summary["top_paths"], [("/a", 3), ("/b", 1)])
        self.assertEqual(self.summary["top_ips"], [("1.1.1.1", 2), ("2.2.2.2", 2)])

    def test_latency(self):
        self.assertEqual(self.summary["latency_samples"], 3)
        self.assertAlmostEqual(self.summary["p95_latency_ms"], 29.0)
        self.assertAlmostEqual(self.summary["p50_latency_ms"], 20.0)

    def test_empty(self):
        summary = stats.summarize([])
        self.assertEqual(summary["records"], 0)
        self.assertIsNone(summary["first_ts"])
        self.assertEqual(summary["error_rate"], 0.0)


if __name__ == "__main__":
    unittest.main()
