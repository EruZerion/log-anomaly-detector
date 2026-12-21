"""Rendering of analysis results: Markdown report, CSV and JSON export."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Sequence

from .anomaly import Anomaly

__all__ = [
    "CSV_FIELDS",
    "build_json",
    "render_markdown",
    "write_csv",
    "write_report",
]

#: Column order of the CSV export.
CSV_FIELDS = ("kind", "metric", "timestamp", "value", "score", "detail")

#: Human readable headings for the anomaly kinds.
_KIND_TITLES = {
    "zscore": "Rolling z-score",
    "iqr": "IQR outliers",
    "burst": "Bursts",
}

_DEFAULT_SETTINGS = {
    "window": 30,
    "threshold": 3.0,
    "iqr_k": 1.5,
    "min_5xx": 3,
    "burst_gap": 60,
    "ip_threshold": 30,
    "ip_window": 60,
}


def _fmt_ts(ts: datetime | None, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    return ts.strftime(fmt) if ts is not None else "n/a"


def _fmt_num(value: float | None, digits: int = 2) -> str:
    if value is None:
        return "n/a"
    return f"{value:.{digits}f}"


def _fmt_value(value: float) -> str:
    return f"{value:g}"


def _cell(value: object) -> str:
    """Make a value safe inside a Markdown table cell."""
    return str(value).replace("|", "\\|").replace("\n", " ")


def _table(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(_cell(cell) for cell in row) + " |")
    return "\n".join(lines)


def render_markdown(
    summary: dict,
    anomalies: Sequence[Anomaly],
    *,
    source: str = "<unknown>",
    formats: dict[str, int] | None = None,
    malformed: int = 0,
    settings: dict | None = None,
    generated_at: datetime | None = None,
) -> str:
    """Build the full Markdown report as a string."""
    settings = {**_DEFAULT_SETTINGS, **(settings or {})}
    generated_at = generated_at or datetime.now(timezone.utc).replace(tzinfo=None)
    formats = formats or {}

    out: list[str] = []
    out.append("# Log Anomaly Report")
    out.append("")
    out.append(f"**Source:** `{source}`  ")
    out.append(f"**Generated:** {_fmt_ts(generated_at)} UTC  ")
    out.append(f"**Records analyzed:** {summary.get('records', 0)}")
    out.append("")

    # -- Summary ---------------------------------------------------------
    latency = summary.get("p95_latency_ms")
    latency_cell = (
        f"{_fmt_num(latency)} ms ({summary.get('latency_samples', 0)} samples)"
        if latency is not None
        else "n/a (no latency field)"
    )
    out.append("## Summary")
    out.append("")
    out.append(
        _table(
            ("Metric", "Value"),
            (
                ("Lines parsed", summary.get("records", 0)),
                ("Malformed lines skipped", malformed),
                (
                    "Formats detected",
                    ", ".join(
                        f"{name}: {count}" for name, count in sorted(formats.items())
                    )
                    or "n/a",
                ),
                (
                    "Time range",
                    f"{_fmt_ts(summary.get('first_ts'))} -> "
                    f"{_fmt_ts(summary.get('last_ts'))}",
                ),
                ("Minutes covered", summary.get("minutes", 0)),
                (
                    "Requests per minute (avg)",
                    _fmt_num(summary.get("requests_per_minute_avg")),
                ),
                ("Peak requests per minute", summary.get("peak_requests_per_minute", 0)),
                ("Error records", summary.get("errors", 0)),
                ("Error rate", f"{_fmt_num((summary.get('error_rate') or 0) * 100)}%"),
                ("Latency p95", latency_cell),
            ),
        )
    )
    out.append("")

    # -- Status distribution --------------------------------------------
    out.append("## Status distribution")
    out.append("")
    status = summary.get("status") or {}
    if status:
        total = sum(status.values())
        out.append(
            _table(
                ("Status", "Count", "Share"),
                (
                    (
                        code,
                        count,
                        f"{count / total * 100:.2f}%",
                    )
                    for code, count in sorted(status.items())
                ),
            )
        )
    else:
        out.append("_No HTTP status codes found in this log._")
    out.append("")

    # -- Top paths / IPs -------------------------------------------------
    out.append("## Top request paths")
    out.append("")
    paths = summary.get("top_paths") or []
    if paths:
        out.append(_table(("Path", "Requests"), paths))
    else:
        out.append("_No request paths found in this log._")
    out.append("")

    out.append("## Top client IPs")
    out.append("")
    ips = summary.get("top_ips") or []
    if ips:
        out.append(_table(("IP", "Requests"), ips))
    else:
        out.append("_No client IPs found in this log._")
    out.append("")

    # -- Anomalies -------------------------------------------------------
    out.append("## Anomalies")
    out.append("")
    if anomalies:
        out.append(f"**{len(anomalies)} anomalies detected.**")
        out.append("")
        grouped: dict[str, list[Anomaly]] = {}
        for anomaly in anomalies:
            grouped.setdefault(anomaly.kind, []).append(anomaly)
        for kind in ("zscore", "iqr", "burst"):
            group = grouped.get(kind)
            if not group:
                continue
            out.append(f"### {_KIND_TITLES.get(kind, kind)}")
            out.append("")
            out.append(
                _table(
                    ("Time", "Metric", "Value", "Score", "Detail"),
                    (
                        (
                            _fmt_ts(item.ts),
                            item.metric,
                            _fmt_value(item.value),
                            _fmt_num(item.score),
                            item.detail,
                        )
                        for item in group
                    ),
                )
            )
            out.append("")
    else:
        out.append("_No anomalies detected._")
        out.append("")

    # -- Settings --------------------------------------------------------
    out.append("## Detection settings")
    out.append("")
    out.append(
        _table(
            ("Setting", "Value"),
            (
                ("Rolling window (minutes)", settings["window"]),
                ("Z-score threshold", settings["threshold"]),
                ("IQR multiplier", settings["iqr_k"]),
                ("5xx burst: min responses", settings["min_5xx"]),
                ("5xx burst: max gap (s)", settings["burst_gap"]),
                ("IP storm: min requests", settings["ip_threshold"]),
                ("IP storm: window (s)", settings["ip_window"]),
            ),
        )
    )
    out.append("")

    # -- Notes -----------------------------------------------------------
    out.append("## Notes")
    out.append("")
    out.append(
        "- Timestamps are normalized to naive UTC; the timezone offset of "
        "each line is applied before bucketing."
    )
    out.append(
        "- An *error* is an HTTP 5xx response or a record whose level is "
        "ERROR/CRITICAL."
    )
    out.append(
        "- The rolling z-score compares a minute with the previous "
        f"{settings['window']} minutes only (the current minute is excluded "
        "from its own baseline). Scores are capped at 99.9."
    )
    out.append(
        "- IQR outliers use Tukey fences (Q1 - k*IQR, Q3 + k*IQR) on the "
        "per-minute request counts."
    )
    out.append(
        "- Bursts are rule based: repeated 5xx responses close together, or "
        "a single IP exceeding the request threshold."
    )
    out.append(
        "- Detection is deterministic; running the same command on the same "
        "file always yields the same anomalies."
    )
    out.append("")
    return "\n".join(out)


def write_report(path: str | Path, markdown: str) -> None:
    """Write the Markdown report to ``path`` (UTF-8)."""
    Path(path).write_text(markdown, encoding="utf-8")


def write_csv(path: str | Path, anomalies: Sequence[Anomaly]) -> None:
    """Export the anomalies as CSV with the :data:`CSV_FIELDS` columns."""
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for anomaly in anomalies:
            row = anomaly.as_dict()
            writer.writerow(
                {
                    "kind": row["kind"],
                    "metric": row["metric"],
                    "timestamp": row["timestamp"],
                    "value": _fmt_value(row["value"]),
                    "score": f"{row['score']:.3f}",
                    "detail": row["detail"],
                }
            )


def build_json(
    summary: dict,
    anomalies: Sequence[Anomaly],
    *,
    source: str = "<unknown>",
    formats: dict[str, int] | None = None,
    malformed: int = 0,
    settings: dict | None = None,
    generated_at: datetime | None = None,
) -> str:
    """Machine-readable export of the whole analysis."""
    settings = {**_DEFAULT_SETTINGS, **(settings or {})}
    generated_at = generated_at or datetime.now(timezone.utc).replace(tzinfo=None)
    payload = {
        "source": source,
        "generated_at": generated_at.isoformat(sep=" "),
        "formats": dict(formats or {}),
        "malformed_lines": malformed,
        "settings": settings,
        "summary": summary,
        "anomalies": [anomaly.as_dict() for anomaly in anomalies],
        "anomaly_count": len(anomalies),
    }
    return json.dumps(payload, indent=2, default=str)
