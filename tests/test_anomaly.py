"""Tests for logdet.anomaly."""

import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from logdet.anomaly import (  # noqa: E402
    Z_SCORE_CAP,
    detect_5xx_bursts,
    detect_all,
    detect_ip_storms,
    iqr_anomalies,
    iqr_bounds,
    iqr_outliers,
    rolling_zscore,
    zscore_anomalies,
)
from logdet.parser import LogRecord, parse_file  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
BASE = datetime(2024, 10, 10, 12, 0, 0)


class RollingZScoreTests(unittest.TestCase):
    def test_spike_is_flagged(self):
        values = [5.0] * 30 + [50.0]
        points = rolling_zscore(values, window=30, threshold=3.0)
        self.assertEqual(len(points), 1)
        self.assertEqual(points[0].index, 30)
        self.assertEqual(points[0].value, 50.0)
        self.assertEqual(points[0].z, Z_SCORE_CAP)  # zero-variance baseline

    def test_flat_series_has_no_anomaly(self):
        self.assertEqual(rolling_zscore([5.0] * 40, window=30), [])

    def test_high_variance_bump_is_not_flagged(self):
        values = [10.0, 1.0] * 15 + [11.0]
        self.assertEqual(rolling_zscore(values, window=30, threshold=3.0), [])

    def test_baseline_excludes_current_point(self):
        # If the spike were part of its own baseline, the mean would be 6.45
        # and the z-score ~5.4 instead of the capped value that a
        # zero-variance baseline produces.
        point = rolling_zscore([5.0] * 30 + [50.0], window=30)[0]
        self.assertEqual(point.index, 30)
        self.assertEqual(point.mean, 5.0)
        self.assertEqual(point.std, 0.0)
        self.assertEqual(point.z, Z_SCORE_CAP)

    def test_min_value_filters_small_values(self):
        values = [0.0] * 30 + [1.0]
        self.assertEqual(len(rolling_zscore(values, window=30, min_value=1.0)), 1)
        self.assertEqual(rolling_zscore(values, window=30, min_value=2.0), [])

    def test_invalid_window(self):
        with self.assertRaises(ValueError):
            rolling_zscore([1, 2, 3], window=0)

    def test_series_wrapper_keeps_timestamps(self):
        series = [(BASE + timedelta(minutes=i), 5.0) for i in range(30)]
        series.append((BASE + timedelta(minutes=30), 50.0))
        anomalies = zscore_anomalies(series, window=30, threshold=3.0, metric="requests")
        self.assertEqual(len(anomalies), 1)
        self.assertEqual(anomalies[0].kind, "zscore")
        self.assertEqual(anomalies[0].metric, "requests")
        self.assertEqual(anomalies[0].ts, BASE + timedelta(minutes=30))
        self.assertIn("rolling mean 5.00", anomalies[0].detail)


class IqrTests(unittest.TestCase):
    def setUp(self):
        self.values = [1.0, 2.0, 3.0, 4.0, 5.0] * 6 + [50.0]

    def test_bounds(self):
        lower, upper = iqr_bounds(self.values)
        self.assertAlmostEqual(lower, -1.0)
        self.assertAlmostEqual(upper, 7.0)

    def test_outlier(self):
        outliers = iqr_outliers(self.values)
        self.assertEqual(len(outliers), 1)
        index, value, _, _ = outliers[0]
        self.assertEqual(index, 30)
        self.assertEqual(value, 50.0)

    def test_flat_series_has_no_outlier(self):
        self.assertEqual(iqr_outliers([3.0] * 20), [])

    def test_empty(self):
        self.assertIsNone(iqr_bounds([]))
        self.assertEqual(iqr_outliers([]), [])

    def test_anomalies_wrapper(self):
        series = [(BASE + timedelta(minutes=i), value) for i, value in enumerate(self.values)]
        anomalies = iqr_anomalies(series, metric="requests")
        self.assertEqual(len(anomalies), 1)
        self.assertEqual(anomalies[0].kind, "iqr")
        self.assertEqual(anomalies[0].ts, BASE + timedelta(minutes=30))
        self.assertIn("above upper fence", anomalies[0].detail)


def http(offset, status, ip="1.1.1.1"):
    return LogRecord(
        ts=BASE + timedelta(seconds=offset), status=status, ip=ip, message="test"
    )


class BurstTests(unittest.TestCase):
    def test_5xx_burst(self):
        records = [http(0, 500), http(10, 502), http(20, 503), http(30, 500)]
        bursts = detect_5xx_bursts(records)
        self.assertEqual(len(bursts), 1)
        self.assertEqual(bursts[0].kind, "burst")
        self.assertEqual(bursts[0].metric, "5xx")
        self.assertEqual(bursts[0].value, 4.0)
        self.assertEqual(bursts[0].ts, BASE)

    def test_two_errors_are_not_a_burst(self):
        self.assertEqual(detect_5xx_bursts([http(0, 500), http(10, 502)]), [])

    def test_errors_far_apart_are_separate(self):
        records = [http(0, 500), http(200, 502), http(400, 503)]
        self.assertEqual(detect_5xx_bursts(records), [])

    def test_non_5xx_ignored(self):
        records = [http(0, 200), http(1, 404), http(2, 301)]
        self.assertEqual(detect_5xx_bursts(records), [])

    def test_ip_storm(self):
        records = [http(i, 200, ip="9.9.9.9") for i in range(25)]
        storms = detect_ip_storms(records, threshold=20, window_seconds=60)
        self.assertEqual(len(storms), 1)
        self.assertEqual(storms[0].metric, "ip")
        self.assertEqual(storms[0].value, 25.0)
        self.assertIn("9.9.9.9", storms[0].detail)
        self.assertEqual(detect_ip_storms(records, threshold=30), [])

    def test_ip_storm_ignores_spread_out_requests(self):
        records = [http(i * 30, 200, ip="9.9.9.9") for i in range(25)]
        self.assertEqual(detect_ip_storms(records, threshold=20, window_seconds=60), [])


class DetectAllTests(unittest.TestCase):
    def test_planted_spike_and_burst_in_example(self):
        result = parse_file(ROOT / "examples" / "access.log")
        anomalies = detect_all(result.records, window=30, threshold=3.0)
        spikes = [
            anomaly
            for anomaly in anomalies
            if anomaly.kind == "zscore" and anomaly.metric == "requests"
        ]
        self.assertIn(datetime(2024, 10, 10, 12, 40), [a.ts for a in spikes])
        bursts = [
            anomaly
            for anomaly in anomalies
            if anomaly.kind == "burst" and anomaly.metric == "5xx"
        ]
        self.assertEqual(len(bursts), 1)
        self.assertEqual(bursts[0].value, 6.0)

    def test_is_deterministic(self):
        result = parse_file(ROOT / "examples" / "access.log")
        first = detect_all(result.records)
        second = detect_all(result.records)
        self.assertEqual(first, second)

    def test_sorted_by_time(self):
        result = parse_file(ROOT / "examples" / "access.log")
        anomalies = detect_all(result.records)
        stamps = [anomaly.ts for anomaly in anomalies]
        self.assertEqual(stamps, sorted(stamps))

    def test_empty_input(self):
        self.assertEqual(detect_all([]), [])

    def test_app_log_runs_without_errors(self):
        result = parse_file(ROOT / "examples" / "app.jsonl")
        anomalies = detect_all(result.records, window=2, threshold=2.0)
        self.assertIsInstance(anomalies, list)


if __name__ == "__main__":
    unittest.main()
