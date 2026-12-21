"""Command line interface.

Usage::

    python -m logdet analyze access.log --window 30 --threshold 3 \\
        --out report.md --csv anomalies.csv --json
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, stats
from .anomaly import detect_all
from .parser import format_malformed_warning, parse_file, parse_lines
from .report import build_json, render_markdown, write_csv, write_report

__all__ = ["build_parser", "cmd_analyze", "main"]


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser (``logdet analyze ...``)."""
    parser = argparse.ArgumentParser(
        prog="logdet",
        description=(
            "Parse web/server logs and report anomalies "
            "(rolling z-score, IQR outliers, bursts)."
        ),
        epilog=(
            "Supported formats: Apache/Nginx access logs, JSON lines and "
            "generic 'timestamp LEVEL message' logs (auto-detected)."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    analyze = subparsers.add_parser(
        "analyze",
        help="analyze a log file and report anomalies",
        description="Analyze a log file and report anomalies.",
    )
    analyze.add_argument(
        "path",
        help="log file to analyze ('-' reads from stdin)",
    )
    analyze.add_argument(
        "--window",
        type=int,
        default=30,
        metavar="N",
        help="rolling window in minutes for the z-score (default: 30)",
    )
    analyze.add_argument(
        "--threshold",
        type=float,
        default=3.0,
        metavar="Z",
        help="z-score threshold (default: 3.0)",
    )
    analyze.add_argument(
        "--iqr-k",
        type=float,
        default=1.5,
        metavar="K",
        help="IQR multiplier for the Tukey fences (default: 1.5)",
    )
    analyze.add_argument(
        "--min-5xx",
        type=int,
        default=3,
        metavar="N",
        help="5xx responses needed to call it a burst (default: 3)",
    )
    analyze.add_argument(
        "--burst-gap",
        type=int,
        default=60,
        metavar="S",
        help="max seconds between 5xx responses of one burst (default: 60)",
    )
    analyze.add_argument(
        "--ip-threshold",
        type=int,
        default=30,
        metavar="N",
        help="requests from one IP within the window to flag a storm (default: 30)",
    )
    analyze.add_argument(
        "--ip-window",
        type=int,
        default=60,
        metavar="S",
        help="window in seconds for the IP storm check (default: 60)",
    )
    analyze.add_argument(
        "--top",
        type=int,
        default=10,
        metavar="N",
        help="how many paths/IPs to list in the report (default: 10)",
    )
    analyze.add_argument(
        "--out",
        metavar="MD",
        help="write the Markdown report to this file instead of stdout",
    )
    analyze.add_argument(
        "--csv",
        metavar="CSV",
        help="write the anomalies as CSV to this file",
    )
    analyze.add_argument(
        "--json",
        action="store_true",
        help="print a JSON summary to stdout",
    )
    analyze.set_defaults(func=cmd_analyze)
    return parser


def _read_input(path: str):
    """Return ``(records_result, source_label)`` for a path or stdin."""
    if path == "-":
        return parse_lines(sys.stdin), "<stdin>"
    source = Path(path)
    return parse_file(source), str(source)


def cmd_analyze(args: argparse.Namespace) -> int:
    """Run the whole pipeline for one file."""
    if args.path != "-" and not Path(args.path).is_file():
        print(f"error: no such file: {args.path}", file=sys.stderr)
        return 2
    if args.window < 1:
        print("error: --window must be >= 1", file=sys.stderr)
        return 2

    result, source = _read_input(args.path)
    if result.malformed:
        print(format_malformed_warning(result), file=sys.stderr)
    if not result.records:
        print(f"error: no parseable records in {source}", file=sys.stderr)
        return 1

    settings = {
        "window": args.window,
        "threshold": args.threshold,
        "iqr_k": args.iqr_k,
        "min_5xx": args.min_5xx,
        "burst_gap": args.burst_gap,
        "ip_threshold": args.ip_threshold,
        "ip_window": args.ip_window,
    }
    anomalies = detect_all(
        result.records,
        window=args.window,
        threshold=args.threshold,
        iqr_k=args.iqr_k,
        min_5xx=args.min_5xx,
        burst_gap=args.burst_gap,
        ip_threshold=args.ip_threshold,
        ip_window=args.ip_window,
    )
    summary = stats.summarize(result.records, top=args.top)

    if args.out:
        markdown = render_markdown(
            summary,
            anomalies,
            source=source,
            formats=result.formats,
            malformed=result.malformed_count,
            settings=settings,
        )
        try:
            write_report(args.out, markdown)
        except OSError as exc:
            print(f"error: cannot write {args.out}: {exc}", file=sys.stderr)
            return 2
        print(f"report written to {args.out}", file=sys.stderr)

    if args.csv:
        try:
            write_csv(args.csv, anomalies)
        except OSError as exc:
            print(f"error: cannot write {args.csv}: {exc}", file=sys.stderr)
            return 2
        print(f"{len(anomalies)} anomalies written to {args.csv}", file=sys.stderr)

    if args.json:
        print(
            build_json(
                summary,
                anomalies,
                source=source,
                formats=result.formats,
                malformed=result.malformed_count,
                settings=settings,
            )
        )
    elif not args.out:
        print(
            render_markdown(
                summary,
                anomalies,
                source=source,
                formats=result.formats,
                malformed=result.malformed_count,
                settings=settings,
            )
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry point; returns the process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
