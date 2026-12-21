"""Aggregate statistics over parsed log records.

All functions are pure and deterministic: they take an iterable of
:class:`logdet.parser.LogRecord` and return plain Python structures.
Records without a timestamp are ignored by the time-based helpers (and are
reported separately by :func:`summarize`).
"""

from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timedelta
from typing import Iterable, Mapping, Sequence

from .parser import ERROR_LEVELS, LogRecord

__all__ = [
    "dense_minutes",
    "error_rate",
    "is_error",
    "latencies",
    "minute_floor",
    "p95_latency",
    "per_minute",
    "per_minute_errors",
    "percentile",
    "quantile",
    "status_distribution",
    "summarize",
    "top_ips",
    "top_paths",
]


def minute_floor(ts: datetime) -> datetime:
    """Truncate a timestamp to its minute."""
    return ts.replace(second=0, microsecond=0)


def is_error(record: LogRecord) -> bool:
    """True when the record is an HTTP 5xx response or an error-level line."""
    if record.status is not None and record.status >= 500:
        return True
    return record.level in ERROR_LEVELS


def per_minute(records: Iterable[LogRecord]) -> dict[datetime, int]:
    """Request count per minute, sorted by time."""
    counts = Counter(
        minute_floor(record.ts) for record in records if record.ts is not None
    )
    return dict(sorted(counts.items()))


def per_minute_errors(records: Iterable[LogRecord]) -> dict[datetime, int]:
    """Error count per minute, sorted by time."""
    counts = Counter(
        minute_floor(record.ts)
        for record in records
        if record.ts is not None and is_error(record)
    )
    return dict(sorted(counts.items()))


def dense_minutes(counts: Mapping[datetime, int]) -> list[tuple[datetime, int]]:
    """Fill the gaps of a per-minute mapping with zeros.

    An anomaly detector must see the quiet minutes too, otherwise a burst
    after a long silence looks like a normal neighbor of the previous entry.
    """
    if not counts:
        return []
    start, end = min(counts), max(counts)
    step = timedelta(minutes=1)
    series: list[tuple[datetime, int]] = []
    current = start
    while current <= end:
        series.append((current, counts.get(current, 0)))
        current += step
    return series


def error_rate(records: Iterable[LogRecord]) -> float:
    """Share of error records (0.0 for an empty input)."""
    records = list(records)
    if not records:
        return 0.0
    return sum(1 for record in records if is_error(record)) / len(records)


def status_distribution(records: Iterable[LogRecord]) -> dict[int, int]:
    """HTTP status code counts, sorted by code."""
    counts = Counter(
        record.status for record in records if record.status is not None
    )
    return dict(sorted(counts.items()))


def _rank(counter: Counter[str], limit: int) -> list[tuple[str, int]]:
    """Sort by descending count then ascending name (deterministic ties)."""
    return sorted(counter.items(), key=lambda item: (-item[1], item[0]))[:limit]


def top_paths(records: Iterable[LogRecord], limit: int = 10) -> list[tuple[str, int]]:
    """Most requested paths."""
    return _rank(Counter(record.path for record in records if record.path), limit)


def top_ips(records: Iterable[LogRecord], limit: int = 10) -> list[tuple[str, int]]:
    """Most active client IPs."""
    return _rank(Counter(record.ip for record in records if record.ip), limit)


def latencies(records: Iterable[LogRecord]) -> list[float]:
    """Latencies (ms) of the records that carry one."""
    return [
        record.latency_ms
        for record in records
        if record.latency_ms is not None
    ]


def quantile(values: Sequence[float], q: float) -> float | None:
    """Linear-interpolated quantile (the numpy default), ``q`` in ``[0, 1]``."""
    if not values:
        return None
    if not 0.0 <= q <= 1.0:
        raise ValueError("q must be between 0 and 1")
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = q * (len(ordered) - 1)
    lower = math.floor(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def percentile(values: Sequence[float], p: float) -> float | None:
    """Percentile (0-100) with linear interpolation between closest ranks."""
    if not 0.0 <= p <= 100.0:
        raise ValueError("p must be between 0 and 100")
    return quantile(values, p / 100.0)


def p95_latency(records: Iterable[LogRecord]) -> float | None:
    """95th percentile latency in milliseconds, or ``None`` without samples."""
    return percentile(latencies(records), 95)


def summarize(records: Iterable[LogRecord], top: int = 10) -> dict:
    """Compute every statistic used by the report in one pass.

    Returns a dict with the record count, time range, per-minute traffic,
    error rate, status distribution, top paths/IPs and latency percentiles.
    """
    records = list(records)
    minutes = per_minute(records)
    stamps = [record.ts for record in records if record.ts is not None]
    latency_values = latencies(records)
    timestamped = sum(minutes.values())
    return {
        "records": len(records),
        "records_without_timestamp": len(records) - len(stamps),
        "first_ts": min(stamps) if stamps else None,
        "last_ts": max(stamps) if stamps else None,
        "minutes": len(minutes),
        "requests_per_minute_avg": (
            timestamped / len(minutes) if minutes else 0.0
        ),
        "peak_requests_per_minute": max(minutes.values()) if minutes else 0,
        "errors": sum(1 for record in records if is_error(record)),
        "error_rate": error_rate(records),
        "status": status_distribution(records),
        "top_paths": top_paths(records, top),
        "top_ips": top_ips(records, top),
        "latency_samples": len(latency_values),
        "p50_latency_ms": percentile(latency_values, 50),
        "p95_latency_ms": percentile(latency_values, 95),
    }
