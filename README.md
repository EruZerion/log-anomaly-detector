# log-anomaly-detector

A dependency-free Python CLI that parses web/server logs and reports anomalies.

It reads Apache/Nginx access logs, JSON-lines application logs or plain
`timestamp LEVEL message` logs, normalizes every line into one record shape,
computes traffic statistics and flags suspicious minutes with three
deterministic detectors: rolling z-scores, IQR outliers and burst rules.
Results are printed as a Markdown report and can be exported to CSV and JSON.

Everything uses the Python standard library only - no pip install, no
network access, no ML service.

---

## 📸 Preview

![log-anomaly-detector terminal preview](docs/preview-terminal.png)

<sub>Keluaran nyata dari <code>python -m logdet analyze examples/access.log --window 30 --threshold 3</code>.</sub>

## Features

- **Format auto-detection** - Apache/Nginx combined & common logs (including
  nginx `$request_time`), JSON lines, and generic application logs can even be
  mixed in the same file.
- **Normalized records** - `ts, level, status, ip, path, message` (+
  `latency_ms`), with every timestamp converted to naive UTC.
- **Fault tolerant** - malformed lines are skipped and reported as counted
  warnings instead of crashing the run.
- **Statistics** - per-minute traffic, error rate, status distribution, top
  paths, top client IPs, p50/p95 latency.
- **Three anomaly detectors** - rolling-window z-score (request rate and
  error rate), IQR/Tukey outliers, and burst detection (repeated 5xx, single-IP
  storms). All are configurable and fully deterministic.
- **Reports** - a Markdown report, a CSV export of the anomalies and a JSON
  export of the whole analysis.
- **Tested** - 72 unit tests covering parsers, statistics, detectors, report
  rendering and the CLI.
- **Zero dependencies** - pure standard library, Python 3.9+.

## Requirements

Python 3.9 or newer. Development and testing were done with Python 3.14; no
third-party packages are used.

## Installation

There is nothing to install if you just want to run it from a checkout:

```bash
git clone https://github.com/EruZerion/log-anomaly-detector.git
cd log-anomaly-detector
python -m logdet analyze examples/access.log
```

Optionally install it as a command (`logdet`) in editable mode:

```bash
python -m pip install -e .
logdet analyze examples/access.log
```

## Usage

```bash
python -m logdet analyze access.log --window 30 --threshold 3 \
    --out report.md --csv anomalies.csv --json
```

`path` may also be `-` to read the log from stdin.

| Option | Default | Description |
| --- | --- | --- |
| `--window N` | `30` | Rolling window (minutes) used as the z-score baseline. |
| `--threshold Z` | `3.0` | Z-score threshold. |
| `--iqr-k K` | `1.5` | IQR multiplier for the Tukey fences. |
| `--min-5xx N` | `3` | 5xx responses needed to call it a burst. |
| `--burst-gap S` | `60` | Max seconds between two 5xx responses of one burst. |
| `--ip-threshold N` | `30` | Requests from a single IP inside the window to flag a storm. |
| `--ip-window S` | `60` | Window (seconds) for the IP storm check. |
| `--top N` | `10` | How many paths/IPs to list in the report. |
| `--out MD` | - | Write the Markdown report to a file instead of stdout. |
| `--csv CSV` | - | Write the anomalies as CSV. |
| `--json` | off | Print a JSON summary to stdout instead of the Markdown report. |

Exit codes: `0` success, `1` nothing could be parsed, `2` bad arguments or an
unwritable output file.

## Supported log formats

Format detection is per line: every parser is tried in priority order and the
first match wins, so a file may mix formats.

| Format | Recognized shape | Example |
| --- | --- | --- |
| Apache / Nginx access log | `IP ident user [time] "request" status size ["referer"] ["ua"] [request_time]` | `10.0.0.7 - - [10/Oct/2024:12:00:12 +0000] "GET /api/cart HTTP/1.1" 200 2002 "-" "curl/8.4.0" 0.056` |
| JSON lines | a JSON object with at least one known key | `{"timestamp": "2024-10-10T12:00:00Z", "level": "INFO", "message": "started", "latency_ms": 12.4}` |
| Generic application log | `YYYY-MM-DD[ T]HH:MM:SS[,ms][Z or offset] LEVEL [module] message` | `2024-10-10 13:55:36,123 ERROR [db] connection refused` |

Accepted JSON key aliases (first match wins):

- timestamp: `ts`, `timestamp`, `time`, `@timestamp`, `datetime`, `date`
- level: `level`, `severity`, `loglevel`, `log_level`, `lvl`
- status: `status`, `status_code`, `statusCode`, `http_status`, `code`
- client: `ip`, `remote_addr`, `client_ip`, `client`, `host`
- path: `path`, `url`, `request_uri`, `request`, `uri`, `endpoint`
- message: `message`, `msg`, `text`, `event`, `error`
- latency: `latency_ms`, `duration_ms`, `elapsed_ms`, `response_time_ms`,
  `latency`, `duration`, `elapsed`, `request_time`, `response_time`

Latency values are milliseconds, except `request_time`/`response_time` which
follow the nginx convention of seconds and are converted to milliseconds.

Levels are uppercased and aliased (`warning` -> `WARN`, `fatal` -> `CRITICAL`,
...). Access-log lines with a 5xx status are tagged `ERROR`.

## The normalized record

Every parsed line becomes a `logdet.parser.LogRecord`:

```python
LogRecord(
    ts=datetime(2024, 10, 10, 12, 0, 12),  # naive UTC
    level=None,                            # WARN / ERROR / ... when known
    status=200,                            # HTTP status when present
    ip="10.0.0.7",
    path="/api/cart",
    message="GET /api/cart -> 200",
    latency_ms=56.0,
    raw='10.0.0.7 - - [10/Oct/2024:12:00:12 +0000] "GET /api/cart HTTP/1.1" ...',
)
```

## Detection methods

All detectors work on the per-minute request series (gap minutes are filled
with zeros) and are pure functions - the same log always produces the same
findings.

### Rolling z-score

For every minute `i` after the first `window` minutes, the baseline is the
previous `window` minutes, **excluding** minute `i` itself:

```
mean = average(values[i-window:i])
std  = population standard deviation(values[i-window:i])
z    = (values[i] - mean) / std
```

A minute is reported when `z >= threshold` (positive deviations only) and its
value is at least 1 (at least 2 for the error series, so that a single isolated
error is not reported twice - once as a z-score and once as a burst). When the
baseline has zero variance, `z` is capped at `99.9` so the score stays finite
and serializable. This is the detector that catches an abrupt traffic spike or
a sudden jump in errors.

### IQR outliers

Tukey fences over the per-minute request counts:

```
Q1, Q3  = first and third quartile (linear interpolation)
IQR     = Q3 - Q1
lower   = Q1 - k * IQR
upper   = Q3 + k * IQR
```

Values outside the fences are reported, with a score in IQR units beyond the
fence. IQR makes no assumption about the distribution, which complements the
z-score's normality assumption. If the IQR is zero the fences collapse onto the
quartiles.

### Bursts

Rule-based checks on the raw records:

- **Repeated 5xx** - server errors closer than `--burst-gap` seconds to each
  other are grouped; a group with at least `--min-5xx` responses is a burst.
- **IP storm** - a sliding window of `--ip-window` seconds per client IP;
  an IP with at least `--ip-threshold` requests inside it is flagged.

## Example output

`python -m logdet analyze examples/access.log --window 30 --threshold 3`
(abridged - `examples/access.log` contains one planted traffic spike at 12:40
and one planted 5xx burst at 12:45):

```markdown
# Log Anomaly Report

**Source:** `examples\access.log`
**Generated:** 2026-12-21 02:51:14 UTC
**Records analyzed:** 222

## Summary

| Metric | Value |
| --- | --- |
| Lines parsed | 222 |
| Malformed lines skipped | 0 |
| Formats detected | apache: 222 |
| Time range | 2024-10-10 12:00:12 -> 2024-10-10 12:59:34 |
| Minutes covered | 60 |
| Requests per minute (avg) | 3.70 |
| Peak requests per minute | 22 |
| Error records | 8 |
| Error rate | 3.60% |
| Latency p95 | 485.40 ms (222 samples) |

## Status distribution

| Status | Count | Share |
| --- | --- | --- |
| 200 | 201 | 90.54% |
| 404 | 13 | 5.86% |
| 500 | 2 | 0.90% |
| 502 | 3 | 1.35% |
| 503 | 2 | 0.90% |
| 504 | 1 | 0.45% |

## Anomalies

**4 anomalies detected.**

### Rolling z-score

| Time | Metric | Value | Score | Detail |
| --- | --- | --- | --- | --- |
| 2024-10-10 12:40:00 | requests | 22 | 14.01 | requests 22 vs rolling mean 3.93 (std 1.29, z=14.01) |
| 2024-10-10 12:45:00 | errors | 6 | 33.24 | errors 6 vs rolling mean 0.03 (std 0.18, z=33.24) |

### IQR outliers

| Time | Metric | Value | Score | Detail |
| --- | --- | --- | --- | --- |
| 2024-10-10 12:40:00 | requests | 22 | 4.17 | requests 22 above upper fence 9.50 |

### Bursts

| Time | Metric | Value | Score | Detail |
| --- | --- | --- | --- | --- |
| 2024-10-10 12:45:05 | 5xx | 6 | 2.00 | 6 server errors (502, 503, 504) between 2024-10-10 12:45:05 and 2024-10-10 12:45:25 from 10.0.0.4, 10.0.0.7 |
```

The same run with `--csv anomalies.csv` writes one row per anomaly:

```csv
kind,metric,timestamp,value,score,detail
iqr,requests,2024-10-10 12:40:00,22,4.167,requests 22 above upper fence 9.50
zscore,requests,2024-10-10 12:40:00,22,14.013,"requests 22 vs rolling mean 3.93 (std 1.29, z=14.01)"
zscore,errors,2024-10-10 12:45:00,6,33.239,"errors 6 vs rolling mean 0.03 (std 0.18, z=33.24)"
burst,5xx,2024-10-10 12:45:05,6,2.000,"6 server errors (502, 503, 504) between 2024-10-10 12:45:05 and 2024-10-10 12:45:25 from 10.0.0.4, 10.0.0.7"
```

## Library usage

The CLI is a thin layer over the modules, which are meant to be imported:

```python
from logdet.parser import parse_file, format_malformed_warning
from logdet.stats import summarize
from logdet.anomaly import detect_all
from logdet.report import render_markdown

result = parse_file("examples/access.log")
if result.malformed:
    print(format_malformed_warning(result))

anomalies = detect_all(result.records, window=30, threshold=3.0)
summary = summarize(result.records)
print(render_markdown(summary, anomalies, source="examples/access.log"))
```

## Testing

From the repository root:

```bash
python -m unittest discover -s tests -v
```

Expected tail of the output:

```
----------------------------------------------------------------------
Ran 72 tests in 0.087s

OK
```

The suite covers each parser format, malformed-line counting, statistics
math, z-score/IQR/burst detection (including the planted spike in the example
log), report and CSV rendering, and a CLI smoke test with temporary output
files.

## Project layout

```
log-anomaly-detector/
├── logdet/
│   ├── __init__.py
│   ├── __main__.py      # python -m logdet
│   ├── parser.py        # format detection + normalized records
│   ├── stats.py         # per-minute counts, error rate, top paths/IPs, p95
│   ├── anomaly.py       # rolling z-score, IQR, burst detection
│   ├── report.py        # Markdown report, CSV and JSON export
│   └── cli.py           # argparse entry point
├── examples/
│   ├── access.log       # synthetic Apache log with a planted spike and a 5xx burst
│   └── app.jsonl        # synthetic JSON-lines application log
├── scripts/
│   └── generate_examples.py  # regenerates the examples deterministically
├── tests/
│   ├── test_parser.py
│   ├── test_stats.py
│   ├── test_anomaly.py
│   ├── test_report.py
│   └── test_cli.py
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── LICENSE
├── README.md
├── SECURITY.md
└── pyproject.toml
```

## Limitations

- The whole file is loaded in memory; it is designed for logs up to a few
  hundred MB, not for streaming multi-GB files.
- Timestamps are normalized to naive UTC. Logs without any timezone
  information are assumed to already be UTC.
- Latency statistics and latency outliers only exist when the log carries a
  latency field.
- The generic parser extracts the timestamp, level and message only - it does
  not guess status codes or IPs out of free-form messages.
- Detection needs some history: the z-score cannot evaluate the first
  `window` minutes of a file, and a file shorter than `window + 1` minutes
  produces no z-score findings (the IQR and burst detectors still run).
- The IQR fences collapse onto the quartiles when the IQR is zero.
- The 5xx burst grouping is time based; it has no request-id correlation, so
  two unrelated errors 59 seconds apart may be grouped together.
- Anomalies are heuristic signals to investigate, not proof of an incident.

## Roadmap

- Additional formats: syslog/RFC 5424, journald, CSV, Kubernetes ingress logs.
- Streaming/incremental processing for very large files.
- A configuration file for reusable detection profiles.
- Configurable bucket size (not only per minute).
- HTML output and an `--fail-on-anomaly` exit code for CI pipelines.
- Pluggable detectors (e.g. seasonal baselines).

## Contributing

Issues and pull requests are welcome - see [CONTRIBUTING.md](CONTRIBUTING.md).
This project follows the [Code of Conduct](CODE_OF_CONDUCT.md) and the
security policy in [SECURITY.md](SECURITY.md).

## License

MIT License - see [LICENSE](LICENSE). Copyright (c) 2026 EruZerion.
