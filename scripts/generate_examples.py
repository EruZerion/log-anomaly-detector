"""Regenerate the synthetic example logs (fully deterministic).

Run from the repository root::

    python scripts/generate_examples.py

``examples/access.log`` is an Apache/Nginx-style access log with one planted
traffic spike and one planted 5xx burst.  ``examples/app.jsonl`` is an
application log in JSON-lines format, including two malformed lines so the
"skipped lines" warning can be demonstrated.
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
START = datetime(2024, 10, 10, 12, 0, 0)
SEED = 20241010

PATHS = [
    "/",
    "/index.html",
    "/api/products",
    "/api/cart",
    "/api/checkout",
    "/api/search",
    "/static/app.css",
    "/static/app.js",
    "/images/logo.png",
]
IPS = [
    "10.0.0.4",
    "10.0.0.7",
    "10.0.0.9",
    "172.16.4.20",
    "172.16.4.31",
    "192.168.1.15",
    "192.168.1.22",
    "203.0.113.8",
]
AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4)",
    "Mozilla/5.0 (X11; Linux x86_64)",
    "curl/8.4.0",
    "python-requests/2.31",
]
METHODS = ["GET"] * 8 + ["POST", "HEAD"]
APP_MESSAGES = [
    "order created",
    "cart updated",
    "cache miss for /api/products",
    "payment provider responded",
    "session refreshed",
    "inventory check ok",
    "slow query on orders (210ms)",
    "retry scheduled for webhook",
]


def apache_line(
    ts: datetime,
    ip: str,
    method: str,
    path: str,
    status: int,
    size: int,
    latency: float,
    agent: str,
) -> str:
    stamp = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (
        f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} {size} '
        f'"-" "{agent}" {latency:.3f}'
    )


def build_access_log() -> list[str]:
    rng = random.Random(SEED)
    entries: list[tuple[datetime, str]] = []

    def add(ts, ip, method, path, status, latency, agent):
        size = rng.randint(180, 9800)
        entries.append(
            (ts, apache_line(ts, ip, method, path, status, size, latency, agent))
        )

    # 60 minutes of ordinary traffic: 1-5 requests per minute.
    for minute in range(60):
        base = START + timedelta(minutes=minute)
        for _ in range(rng.randint(1, 5)):
            ts = base + timedelta(seconds=rng.randint(0, 59))
            status = 200 if rng.random() > 0.06 else 404
            add(
                ts,
                rng.choice(IPS),
                rng.choice(METHODS),
                rng.choice(PATHS),
                status,
                rng.uniform(0.008, 0.09),
                rng.choice(AGENTS),
            )

    # Planted traffic spike: minute 40, 20 extra requests from 4 IPs.
    spike = START + timedelta(minutes=40)
    for i in range(20):
        add(
            spike + timedelta(seconds=2 + i * 2),
            IPS[i % 4],
            "GET",
            rng.choice(PATHS),
            200,
            rng.uniform(0.25, 0.60),
            AGENTS[0],
        )

    # Planted 5xx burst: minute 45, six server errors within 25 seconds.
    burst = START + timedelta(minutes=45)
    for i, status in enumerate([502, 502, 503, 504, 502, 503]):
        add(
            burst + timedelta(seconds=5 + i * 4),
            IPS[i % 2],
            "POST",
            "/api/checkout",
            status,
            rng.uniform(1.2, 2.5),
            AGENTS[1],
        )

    # Two isolated server errors elsewhere - not bursts.
    add(START + timedelta(minutes=10, seconds=12), IPS[5], "GET", "/api/products", 500, 0.45, AGENTS[2])
    add(START + timedelta(minutes=30, seconds=40), IPS[6], "GET", "/api/search", 500, 0.62, AGENTS[2])

    entries.sort(key=lambda item: item[0])
    return [line for _, line in entries]


def build_app_log() -> list[str]:
    rng = random.Random(SEED + 1)
    lines: list[str] = []
    levels = ["INFO"] * 6 + ["DEBUG", "INFO", "WARN"]

    for i in range(34):
        ts = START + timedelta(seconds=i * 9)
        level = rng.choice(levels)
        entry: dict = {
            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "level": level,
            "logger": "checkout.api",
            "message": rng.choice(APP_MESSAGES),
        }
        if rng.random() < 0.4:
            entry["latency_ms"] = round(rng.uniform(4, 120), 1)
        if level == "WARN":
            entry["path"] = rng.choice(PATHS)
            entry["ip"] = rng.choice(IPS)
        lines.append(json.dumps(entry))

    # A few server-side errors with HTTP details, using alternative key names.
    for offset, path in ((120, "/api/checkout"), (260, "/api/search"), (380, "/api/cart")):
        ts = START + timedelta(seconds=offset)
        lines.append(
            json.dumps(
                {
                    "ts": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "severity": "error",
                    "status_code": 500,
                    "remote_addr": IPS[3],
                    "request": f"GET {path} HTTP/1.1",
                    "msg": f"unhandled exception while serving {path}",
                    "response_time": 0.412,
                }
            )
        )

    # Two malformed lines (a truncated JSON object and a plain-text line).
    lines.insert(12, '{"timestamp": "2024-10-10T12:05:00Z", "level": "ERROR", "message": "truncated')
    lines.insert(25, "Oops: something went wrong")
    return lines


def main() -> None:
    EXAMPLES.mkdir(parents=True, exist_ok=True)
    access = build_access_log()
    app = build_app_log()
    (EXAMPLES / "access.log").write_text("\n".join(access) + "\n", encoding="utf-8")
    (EXAMPLES / "app.jsonl").write_text("\n".join(app) + "\n", encoding="utf-8")
    print(f"examples/access.log: {len(access)} lines")
    print(f"examples/app.jsonl:  {len(app)} lines")


if __name__ == "__main__":
    main()
