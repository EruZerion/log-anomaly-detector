# Security Policy

## Supported versions

The latest release on the default branch receives fixes.

| Version | Supported |
| --- | --- |
| 1.x | yes |

## Reporting a vulnerability

Please do not open a public issue for security problems.

Use GitHub's private reporting: on the repository page go to
**Security -> Report a vulnerability** (GitHub Security Advisories), or contact
the maintainer privately through GitHub. Include:

- a description of the issue and its impact,
- steps to reproduce (a synthetic log snippet is enough),
- the Python version and OS you used,
- any suggested fix.

You can expect an acknowledgement within a few days and a coordinated
disclosure once a fix is ready.

## Threat model

`logdet` is an offline command line tool. Its input - log files - is treated
as **untrusted data**:

- Log lines are matched with regular expressions and never executed,
  evaluated or passed to a shell.
- No network access, no telemetry, no subprocesses are used.
- Nothing is written outside the paths given with `--out` and `--csv`.

Areas worth auditing when you find something odd:

- **Resource exhaustion** - a very large log file is loaded into memory by
  design (see *Limitations* in the README).
- **CSV/Markdown injection** - anomaly details embed strings taken from the
  log (paths, IPs). They are escaped for Markdown tables, but a CSV opened in a
  spreadsheet is still a spreadsheet: inspect exports of untrusted logs
  before opening them in Excel.
- **Parser confusion** - a crafted line could be attributed to the wrong
  format. That only affects the parsed fields, never the process.

## Out of scope

- Vulnerabilities in Python itself or in the standard library.
- Issues that require an attacker who already controls the machine running
  the tool.
