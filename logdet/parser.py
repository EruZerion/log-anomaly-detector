"""Log parsing with automatic format detection.

Every parsed line becomes a :class:`LogRecord` with the normalized fields
``ts, level, status, ip, path, message`` (plus ``latency_ms`` and ``raw``)::

    {"ts": datetime | None, "level": str | None, "status": int | None,
     "ip": str | None, "path": str | None, "message": str,
     "latency_ms": float | None}

Three families of input are understood:

===========  =====================================================================
format       example
===========  =====================================================================
``apache``   ``127.0.0.1 - - [10/Oct/2024:13:55:36 +0000] "GET /a HTTP/1.1" 200 512 "-" "curl/8.4" 0.021``
``json``     ``{"timestamp": "2024-10-10T13:55:36Z", "level": "ERROR", "status": 500, "path": "/api"}``
``generic``  ``2024-10-10 13:55:36,123 ERROR [db] connection refused``
===========  =====================================================================

Timestamps are normalized to **naive UTC** so that records coming from
different formats (and different timezone offsets) can be compared and
bucketed together.  Lines that match no format are skipped and reported as
counted warnings instead of aborting the run.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator, Sequence

__all__ = [
    "ERROR_LEVELS",
    "KNOWN_LEVELS",
    "LogRecord",
    "ParseResult",
    "detect_format",
    "format_malformed_warning",
    "parse_apache",
    "parse_file",
    "parse_generic",
    "parse_json",
    "parse_line",
    "parse_lines",
]

#: Levels that count as an application error.
ERROR_LEVELS = frozenset({"ERROR", "CRITICAL"})

#: Levels the generic parser accepts (after aliasing).
KNOWN_LEVELS = frozenset(
    {"TRACE", "DEBUG", "INFO", "NOTICE", "WARN", "ERROR", "CRITICAL"}
)

#: Normalizes the many spellings of a level into the small set above.
_LEVEL_ALIASES = {
    "WARNING": "WARN",
    "WARN": "WARN",
    "ERR": "ERROR",
    "SEVERE": "ERROR",
    "CRIT": "CRITICAL",
    "FATAL": "CRITICAL",
    "PANIC": "CRITICAL",
    "ALERT": "CRITICAL",
    "EMERG": "CRITICAL",
    "EMERGENCY": "CRITICAL",
}


@dataclass
class LogRecord:
    """A single normalized log entry."""

    ts: datetime | None = None
    level: str | None = None
    status: int | None = None
    ip: str | None = None
    path: str | None = None
    message: str = ""
    latency_ms: float | None = None
    raw: str = field(default="", repr=False)

    def as_dict(self) -> dict:
        """Return a JSON-friendly view of the record."""
        return {
            "ts": self.ts.isoformat() if self.ts is not None else None,
            "level": self.level,
            "status": self.status,
            "ip": self.ip,
            "path": self.path,
            "message": self.message,
            "latency_ms": self.latency_ms,
        }


@dataclass
class ParseResult:
    """Outcome of parsing a whole log file."""

    records: list[LogRecord] = field(default_factory=list)
    malformed: list[tuple[int, str]] = field(default_factory=list)
    formats: dict[str, int] = field(default_factory=dict)

    @property
    def malformed_count(self) -> int:
        return len(self.malformed)

    def format_summary(self) -> str:
        """Human readable ``"format: count"`` summary."""
        if not self.formats:
            return "none"
        return ", ".join(
            f"{name}: {count}" for name, count in sorted(self.formats.items())
        )

    def __len__(self) -> int:
        return len(self.records)

    def __iter__(self) -> Iterator[LogRecord]:
        return iter(self.records)


# ---------------------------------------------------------------------------
# Timestamps and levels
# ---------------------------------------------------------------------------

_TS_FORMATS = (
    "%d/%b/%Y:%H:%M:%S %z",
    "%d/%b/%Y:%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
)

_EPOCH_SECONDS_RE = re.compile(r"^\d{10}(?:\.\d+)?$")
_EPOCH_MILLIS_RE = re.compile(r"^\d{13}(?:\.\d+)?$")


def _to_naive_utc(value: datetime) -> datetime:
    """Normalize an aware datetime to naive UTC (naive input is assumed UTC)."""
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _parse_timestamp(value: object) -> datetime | None:
    """Parse a timestamp from a string or an epoch number.

    Returns a naive UTC datetime, or ``None`` when the value is not a
    recognizable timestamp.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        return _to_naive_utc(value)
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        seconds = float(value)
        if abs(seconds) >= 1e11:  # epoch milliseconds rather than seconds
            seconds /= 1000.0
        try:
            return _to_naive_utc(datetime.fromtimestamp(seconds, timezone.utc))
        except (OverflowError, OSError, ValueError):
            return None

    text = str(value).strip()
    if not text:
        return None

    if _EPOCH_SECONDS_RE.match(text):
        return _parse_timestamp(float(text))
    if _EPOCH_MILLIS_RE.match(text):
        return _parse_timestamp(float(text) / 1000.0)

    iso = text.replace(",", ".").replace("Z", "+00:00")
    try:
        return _to_naive_utc(datetime.fromisoformat(iso))
    except ValueError:
        pass
    for fmt in _TS_FORMATS:
        try:
            return _to_naive_utc(datetime.strptime(text, fmt))
        except ValueError:
            continue
    return None


def _normalize_level(value: object) -> str | None:
    """Uppercase a level and collapse its aliases, e.g. ``warning`` -> ``WARN``."""
    if value is None:
        return None
    text = str(value).strip().upper()
    if not text:
        return None
    return _LEVEL_ALIASES.get(text, text)


# ---------------------------------------------------------------------------
# Apache / Nginx access logs
# ---------------------------------------------------------------------------

_APACHE_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"
    r'"(?P<request>[^"]*)"\s+'
    r"(?P<status>\d{3})\s+(?P<size>\S+)"
    r'(?:\s+"(?P<referer>[^"]*)")?'
    r'(?:\s+"(?P<ua>[^"]*)")?'
    r"(?:\s+(?P<latency>\d+(?:\.\d+)?))?"
    r"\s*$"
)

_REQUEST_RE = re.compile(r"^(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[\d.]+)?$")


def parse_apache(line: str) -> LogRecord | None:
    """Parse an Apache/Nginx access log line (combined, common or with ``$request_time``)."""
    match = _APACHE_RE.match(line)
    if match is None:
        return None
    ts = _parse_timestamp(match.group("ts"))
    if ts is None:
        return None

    request = (match.group("request") or "").strip()
    method = None
    path = None
    request_match = _REQUEST_RE.match(request)
    if request_match is not None:
        method = request_match.group("method")
        path = request_match.group("path")
    elif request and request != "-":
        path = request

    status = int(match.group("status"))
    latency = match.group("latency")
    message = f"{request or '-'} -> {status}"
    if method and path:
        message = f"{method} {path} -> {status}"

    return LogRecord(
        ts=ts,
        level="ERROR" if status >= 500 else None,
        status=status,
        ip=match.group("ip"),
        path=path,
        message=message,
        latency_ms=float(latency) * 1000.0 if latency is not None else None,
        raw=line,
    )


# ---------------------------------------------------------------------------
# JSON lines
# ---------------------------------------------------------------------------

_JSON_TS_KEYS = ("ts", "timestamp", "time", "@timestamp", "datetime", "date")
_JSON_LEVEL_KEYS = ("level", "severity", "loglevel", "log_level", "lvl")
_JSON_STATUS_KEYS = ("status", "status_code", "statusCode", "http_status", "code")
_JSON_IP_KEYS = ("ip", "remote_addr", "client_ip", "client", "host")
_JSON_PATH_KEYS = ("path", "url", "request_uri", "request", "uri", "endpoint")
_JSON_MESSAGE_KEYS = ("message", "msg", "text", "event", "error")
_JSON_LATENCY_KEYS = (
    "latency_ms",
    "duration_ms",
    "elapsed_ms",
    "response_time_ms",
    "latency",
    "duration",
    "elapsed",
    "request_time",
    "response_time",
)
#: Latency keys whose value is in seconds (nginx convention).
_JSON_SECONDS_KEYS = frozenset({"request_time", "response_time"})


def _first(obj: dict, keys: Sequence[str]) -> tuple[str | None, object]:
    for key in keys:
        if key in obj and obj[key] is not None:
            return key, obj[key]
    return None, None


def _as_int(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _as_float(value: object) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def _path_from_value(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text == "-":
        return None
    request_match = _REQUEST_RE.match(text)
    if request_match is not None:
        return request_match.group("path")
    return text.split()[0]


def parse_json(line: str) -> LogRecord | None:
    """Parse a JSON-lines log entry, accepting the common key aliases."""
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        obj = json.loads(stripped)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None

    ts_key, ts_value = _first(obj, _JSON_TS_KEYS)
    _, level_value = _first(obj, _JSON_LEVEL_KEYS)
    _, status_value = _first(obj, _JSON_STATUS_KEYS)
    _, ip_value = _first(obj, _JSON_IP_KEYS)
    _, path_value = _first(obj, _JSON_PATH_KEYS)
    _, message_value = _first(obj, _JSON_MESSAGE_KEYS)
    latency_key, latency_value = _first(obj, _JSON_LATENCY_KEYS)

    if not any(
        value is not None
        for value in (
            ts_key,
            level_value,
            status_value,
            ip_value,
            path_value,
            message_value,
        )
    ):
        return None

    ts = _parse_timestamp(ts_value)
    latency_ms = _as_float(latency_value)
    if latency_ms is not None and latency_key in _JSON_SECONDS_KEYS:
        latency_ms *= 1000.0

    message = str(message_value) if message_value is not None else ""

    return LogRecord(
        ts=ts,
        level=_normalize_level(level_value),
        status=_as_int(status_value),
        ip=str(ip_value) if ip_value is not None else None,
        path=_path_from_value(path_value),
        message=message,
        latency_ms=latency_ms,
        raw=line,
    )


# ---------------------------------------------------------------------------
# Generic application logs
# ---------------------------------------------------------------------------

_GENERIC_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?"
    r"(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"\[?(?P<level>[A-Za-z]{3,10})\]?"
    r"(?:\s+\[[^\]]*\])?"
    r"\s*[-:>]?\s*"
    r"(?P<message>.*)$"
)


def parse_generic(line: str) -> LogRecord | None:
    """Parse ``TIMESTAMP LEVEL message`` application logs."""
    match = _GENERIC_RE.match(line)
    if match is None:
        return None
    level = _normalize_level(match.group("level"))
    if level not in KNOWN_LEVELS:
        return None
    ts = _parse_timestamp(match.group("ts"))
    if ts is None:
        return None
    message = match.group("message").strip()
    return LogRecord(
        ts=ts,
        level=level,
        message=message or line.strip(),
        raw=line,
    )


# ---------------------------------------------------------------------------
# Dispatch helpers
# ---------------------------------------------------------------------------

#: Parsers in priority order; the first one that matches a line wins.
_PARSERS = (
    ("apache", parse_apache),
    ("json", parse_json),
    ("generic", parse_generic),
)


def parse_line(line: str) -> tuple[str, LogRecord] | None:
    """Try every parser on one line; return ``(format_name, record)`` or ``None``."""
    for name, parser in _PARSERS:
        record = parser(line)
        if record is not None:
            return name, record
    return None


def detect_format(lines: Iterable[str], sample: int = 20) -> str:
    """Guess the dominant format of a log by sampling its first lines.

    Returns ``"apache"``, ``"json"``, ``"generic"`` or ``"unknown"``.
    """
    counts: Counter[str] = Counter()
    seen = 0
    for line in lines:
        if not line.strip():
            continue
        parsed = parse_line(line.rstrip("\r\n"))
        if parsed is not None:
            counts[parsed[0]] += 1
        seen += 1
        if seen >= sample:
            break
    if not counts:
        return "unknown"
    return max(counts, key=lambda name: counts[name])


def parse_lines(lines: Iterable[str]) -> ParseResult:
    """Parse an iterable of raw lines, counting malformed ones."""
    result = ParseResult()
    formats: Counter[str] = Counter()
    for lineno, raw in enumerate(lines, 1):
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue
        parsed = parse_line(line)
        if parsed is None:
            result.malformed.append((lineno, line))
            continue
        name, record = parsed
        formats[name] += 1
        result.records.append(record)
    result.formats = dict(formats)
    return result


def parse_file(path: str | Path, encoding: str = "utf-8") -> ParseResult:
    """Parse a log file from disk."""
    with open(path, "r", encoding=encoding, errors="replace") as handle:
        return parse_lines(handle)


def format_malformed_warning(result: ParseResult, limit: int = 3) -> str:
    """Build the counted warning shown for skipped lines."""
    if not result.malformed:
        return ""
    shown = result.malformed[:limit]
    samples = "; ".join(f"line {lineno}: {line[:80]!r}" for lineno, line in shown)
    more = "" if len(result.malformed) <= limit else " ..."
    return f"warning: skipped {len(result.malformed)} malformed line(s): {samples}{more}"
