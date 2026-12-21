"""End-to-end tests for the command line interface."""

import contextlib
import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from logdet.cli import main  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ACCESS_LOG = ROOT / "examples" / "access.log"


def run(argv, stdin=None):
    """Run the CLI capturing stdout and stderr; return (code, out, err)."""
    out, err = io.StringIO(), io.StringIO()
    old_stdin = sys.stdin
    if stdin is not None:
        sys.stdin = io.StringIO(stdin)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
    finally:
        sys.stdin = old_stdin
    return code, out.getvalue(), err.getvalue()


class AnalyzeTests(unittest.TestCase):
    def test_writes_markdown_and_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "report.md"
            csv_path = Path(tmp) / "anomalies.csv"
            code, out, err = run(
                [
                    "analyze",
                    str(ACCESS_LOG),
                    "--window", "30",
                    "--threshold", "3",
                    "--out", str(md),
                    "--csv", str(csv_path),
                ]
            )
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            self.assertIn("report written to", err)

            markdown = md.read_text(encoding="utf-8")
            self.assertIn("# Log Anomaly Report", markdown)
            self.assertIn("## Anomalies", markdown)

            with open(csv_path, newline="", encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            self.assertGreaterEqual(len(rows), 1)
            for row in rows:
                self.assertIn(row["kind"], {"zscore", "iqr", "burst"})
                self.assertTrue(row["detail"])

    def test_json_flag(self):
        code, out, _ = run(["analyze", str(ACCESS_LOG), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["formats"], {"apache": payload["summary"]["records"]})
        self.assertGreaterEqual(payload["anomaly_count"], 1)
        self.assertIn("summary", payload)

    def test_markdown_on_stdout_by_default(self):
        code, out, _ = run(["analyze", str(ACCESS_LOG)])
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("# Log Anomaly Report"))

    def test_stdin(self):
        content = ACCESS_LOG.read_text(encoding="utf-8")
        code, out, _ = run(["analyze", "-", "--json"], stdin=content)
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["source"], "<stdin>")
        self.assertGreater(payload["summary"]["records"], 100)

    def test_missing_file(self):
        code, out, err = run(["analyze", str(ROOT / "nope.log")])
        self.assertEqual(code, 2)
        self.assertIn("no such file", err)

    def test_invalid_window(self):
        code, _, err = run(["analyze", str(ACCESS_LOG), "--window", "0"])
        self.assertEqual(code, 2)
        self.assertIn("--window must be >= 1", err)

    def test_unwritable_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "missing-dir" / "report.md"
            code, _, err = run(["analyze", str(ACCESS_LOG), "--out", str(target)])
            self.assertEqual(code, 2)
            self.assertIn("cannot write", err)

    def test_no_command_prints_help(self):
        code, out, _ = run([])
        self.assertEqual(code, 2)
        self.assertIn("usage:", out)
        self.assertIn("analyze", out)


if __name__ == "__main__":
    unittest.main()
