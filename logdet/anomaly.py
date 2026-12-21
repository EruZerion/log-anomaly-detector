"""Deterministic anomaly detection: rolling z-score, IQR outliers, bursts.

Every method is pure Python and side-effect free, so the same input always
produces the same findings::

    from logdet.parser import parse_file
    from logdet.anomaly import detect_all

    anomalies = detect_all(parse_file("access.log").records, window=30, threshold=3.0)

Three complementary detectors are provided:

* **Rolling z-score** - compares each minute with the previous ``window``
  minutes (the current minute is excluded from its own baseline).  Good at
  spotting abrupt traffic or error spikes.
* **IQR outliers** - the classic Tukey fences ``Q1 - k*IQR`` / ``Q3 + k*IQR``.
  Distribution-aware, so it does not assume a bell curve.
* **Bursts** - rule based: repeated 5xx responses close together, or one IP
  hammering the service inside a short window.
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable, NamedTuple, Sequence

from . import stats
from .parser import LogRecord

__all__ = [
    "Anomaly",
    "ZScorePoint",
    "Z_SCORE_CAP",
    "detect_5xx_bursts",
    "detect_all",
    "detect_bursts",
    "detect_ip_storms",
    "iqr_anomalies",
    "iqr_bounds",
    "iqr_outliers",
    "rolling_zscore",
    "zscore_anomalies",
]

#: Z-scores are capped so that a zero-variance baseline stays serializable.
Z_SCORE_CAP = 99.9

#: A time series of ``(timestamp, value)`` pairs.
Series = Sequence[tuple[datetime, float]]


@dataclass(frozen=True)
class Anomaly:
    """One finding, ready to be rendered in a report or exported to CSV."""

    kind: str  #: "zscore", "iqr" or "burst"
    metric: str  #: what was measured, e.g. "requests", "errors", "5xx", "ip"
    ts: datetime | None
    value: float
    score: float
    detail: str

    def as_dict(self) -> dict:
        return {
            "kind": self.kind,
            "metric": self.metric,
            "timestamp": self.ts.isoformat(sep=" ") if self.ts else "",
            "value": self.value,
            "score": self.score,
            "detail": self.detail,
        }


class ZScorePoint(NamedTuple):
    """A rolling z-score hit."""

    index: int
    value: float
    mean: float
    std: float
    z: float


# ---------------------------------------------------------------------------
# Rolling z-score
# ---------------------------------------------------------------------------


def rolling_zscore(
    values: Sequence[float],
    window: int = 30,
    threshold: float = 3.0,
    min_value: float = 1.0,
) -> list[ZScorePoint]:
    """Flag points that deviate from the *previous* ``window`` points.

    The baseline excludes the point being tested, so a spike cannot hide
    itself by inflating its own mean and standard deviation.  Only positive
    deviations (``z >= threshold``) are reported - a drop in traffic is
    interesting but not an "anomaly" in the sense used here.
    """
    if window < 1:
        raise ValueError("window must be >= 1")
    points: list[ZScorePoint] = []
    for index in range(window, len(values)):
        baseline = values[index - window : index]
        mean = sum(baseline) / len(baseline)
        variance = sum((value - mean) ** 2 for value in baseline) / len(baseline)
        std = math.sqrt(variance)
        value = values[index]
        if value < min_value:
            continue
        if std <= 1e-12:
            if value <= mean:
                continue
            z = Z_SCORE_CAP
        else:
            z = (value - mean) / std
        if z >= threshold:
            points.append(
                ZScorePoint(
                    index=index,
                    value=float(value),
                    mean=mean,
                    std=std,
                    z=min(z, Z_SCORE_CAP),
                )
            )
    return points


def zscore_anomalies(
    series: Series,
    *,
    window: int = 30,
    threshold: float = 3.0,
    metric: str = "requests",
    min_value: float = 1.0,
) -> list[Anomaly]:
    """Run :func:`rolling_zscore` on a time series and build anomalies."""
    values = [value for _, value in series]
    anomalies: list[Anomaly] = []
    for point in rolling_zscore(values, window, threshold, min_value):
        ts, _ = series[point.index]
        anomalies.append(
            Anomaly(
                kind="zscore",
                metric=metric,
                ts=ts,
                value=point.value,
                score=point.z,
                detail=(
                    f"{metric} {point.value:g} vs rolling mean {point.mean:.2f} "
                    f"(std {point.std:.2f}, z={point.z:.2f})"
                ),
            )
        )
    return anomalies


# ---------------------------------------------------------------------------
# IQR outliers
# ---------------------------------------------------------------------------


def iqr_bounds(
    values: Sequence[float], k: float = 1.5
) -> tuple[float, float] | None:
    """Tukey fences ``(lower, upper)`` for a sample, or ``None`` when empty.

    When the interquartile range is zero the fences collapse onto the
    quartiles, so any value outside them is still reported.
    """
    if not values:
        return None
    q1 = stats.quantile(values, 0.25)
    q3 = stats.quantile(values, 0.75)
    iqr = q3 - q1
    return q1 - k * iqr, q3 + k * iqr


def iqr_outliers(
    values: Sequence[float], k: float = 1.5
) -> list[tuple[int, float, float, float]]:
    """Return ``(index, value, lower, upper)`` for every value outside the fences."""
    bounds = iqr_bounds(values, k)
    if bounds is None:
        return []
    lower, upper = bounds
    return [
        (index, value, lower, upper)
        for index, value in enumerate(values)
        if value < lower or value > upper
    ]


def iqr_anomalies(
    series: Series, *, metric: str = "requests", k: float = 1.5
) -> list[Anomaly]:
    """Flag series values outside the Tukey fences."""
    values = [float(value) for _, value in series]
    bounds = iqr_bounds(values, k)
    if bounds is None:
        return []
    lower, upper = bounds
    q1 = stats.quantile(values, 0.25)
    q3 = stats.quantile(values, 0.75)
    scale = (q3 - q1) or 1.0
    anomalies: list[Anomaly] = []
    for ts, value in series:
        if value > upper:
            score = (value - upper) / scale
            detail = f"{metric} {value:g} above upper fence {upper:.2f}"
        elif value < lower:
            score = (lower - value) / scale
            detail = f"{metric} {value:g} below lower fence {lower:.2f}"
        else:
            continue
        anomalies.append(
            Anomaly(
                kind="iqr",
                metric=metric,
                ts=ts,
                value=float(value),
                score=score,
                detail=detail,
            )
        )
    return anomalies


# ---------------------------------------------------------------------------
# Bursts
# ---------------------------------------------------------------------------


def detect_5xx_bursts(
    records: Iterable[LogRecord], *, min_count: int = 3, gap_seconds: int = 60
) -> list[Anomaly]:
    """Group 5xx responses that are closer than ``gap_seconds`` to each other."""
    errors = sorted(
        (
            record
            for record in records
            if record.ts is not None
            and record.status is not None
            and record.status >= 500
        ),
        key=lambda record: record.ts,
    )
    groups: list[list[LogRecord]] = []
    for record in errors:
        if groups and (record.ts - groups[-1][-1].ts).total_seconds() <= gap_seconds:
            groups[-1].append(record)
        else:
            groups.append([record])

    anomalies: list[Anomaly] = []
    for group in groups:
        if len(group) < min_count:
            continue
        first, last = group[0].ts, group[-1].ts
        ips = sorted({record.ip for record in group if record.ip})
        statuses = sorted({record.status for record in group if record.status})
        detail = (
            f"{len(group)} server errors ({', '.join(str(s) for s in statuses)}) "
            f"between {first:%Y-%m-%d %H:%M:%S} and {last:%Y-%m-%d %H:%M:%S}"
        )
        if ips:
            detail += f" from {', '.join(ips)}"
        anomalies.append(
            Anomaly(
                kind="burst",
                metric="5xx",
                ts=first,
                value=float(len(group)),
                score=len(group) / min_count,
                detail=detail,
            )
        )
    return anomalies


def detect_ip_storms(
    records: Iterable[LogRecord], *, threshold: int = 30, window_seconds: int = 60
) -> list[Anomaly]:
    """Flag a single IP sending at least ``threshold`` requests inside a window."""
    by_ip: dict[str, list[datetime]] = defaultdict(list)
    for record in records:
        if record.ip and record.ts is not None:
            by_ip[record.ip].append(record.ts)

    anomalies: list[Anomaly] = []
    for ip in sorted(by_ip):
        times = sorted(by_ip[ip])
        events: list[tuple[datetime, datetime, int]] = []
        end = 0
        for start in range(len(times)):
            if end < start:
                end = start
            limit = times[start] + timedelta(seconds=window_seconds)
            while end < len(times) and times[end] < limit:
                end += 1
            count = end - start
            if count < threshold:
                continue
            window_start, window_end = times[start], times[end - 1]
            if events and window_start <= events[-1][1]:
                previous_start, previous_end, previous_count = events[-1]
                events[-1] = (
                    previous_start,
                    max(previous_end, window_end),
                    max(previous_count, count),
                )
            else:
                events.append((window_start, window_end, count))
        for window_start, window_end, count in events:
            anomalies.append(
                Anomaly(
                    kind="burst",
                    metric="ip",
                    ts=window_start,
                    value=float(count),
                    score=count / threshold,
                    detail=(
                        f"IP {ip} sent {count} requests within {window_seconds}s "
                        f"({window_start:%H:%M:%S}-{window_end:%H:%M:%S})"
                    ),
                )
            )
    return anomalies


def detect_bursts(
    records: Iterable[LogRecord],
    *,
    min_5xx: int = 3,
    gap_seconds: int = 60,
    ip_threshold: int = 30,
    ip_window: int = 60,
) -> list[Anomaly]:
    """Run both burst detectors."""
    records = list(records)
    return detect_5xx_bursts(
        records, min_count=min_5xx, gap_seconds=gap_seconds
    ) + detect_ip_storms(
        records, threshold=ip_threshold, window_seconds=ip_window
    )


# ---------------------------------------------------------------------------
# Everything
# ---------------------------------------------------------------------------


def detect_all(
    records: Iterable[LogRecord],
    *,
    window: int = 30,
    threshold: float = 3.0,
    iqr_k: float = 1.5,
    min_5xx: int = 3,
    burst_gap: int = 60,
    ip_threshold: int = 30,
    ip_window: int = 60,
) -> list[Anomaly]:
    """Run every detector and return the findings sorted by time.

    The error series is aligned on the request timeline so that quiet
    minutes count as zeros for both series.
    """
    records = list(records)
    request_series = stats.dense_minutes(stats.per_minute(records))
    error_counts = stats.per_minute_errors(records)
    error_series: list[tuple[datetime, int]] = [
        (ts, error_counts.get(ts, 0)) for ts, _ in request_series
    ]

    found: list[Anomaly] = []
    found.extend(
        zscore_anomalies(
            request_series, window=window, threshold=threshold, metric="requests"
        )
    )
    found.extend(
        zscore_anomalies(
            error_series,
            window=window,
            threshold=threshold,
            metric="errors",
            min_value=2.0,
        )
    )
    found.extend(iqr_anomalies(request_series, metric="requests", k=iqr_k))
    found.extend(
        detect_bursts(
            records,
            min_5xx=min_5xx,
            gap_seconds=burst_gap,
            ip_threshold=ip_threshold,
            ip_window=ip_window,
        )
    )
    found.sort(key=lambda a: (a.ts or datetime.min, a.kind, a.metric, -a.value))
    return found
