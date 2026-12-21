# Contributing

Thanks for taking the time to improve `log-anomaly-detector`! Bug reports,
feature ideas, documentation fixes and pull requests are all welcome.

## Getting started

1. Fork the repository and create a branch:
   `git checkout -b feature/my-change`.
2. Run the tool from the checkout - there is nothing to install:
   `python -m logdet analyze examples/access.log`.
3. Make your change.
4. Run the test suite (see below) before opening a pull request.

## Development environment

- Python 3.9+ (3.14 is what the project is tested with).
- **Standard library only.** The project has zero runtime dependencies and
  that is a core feature - please do not add any. If you think one is really
  necessary, open an issue first and explain why.

## Tests

Every change must keep the suite green:

```bash
python -m unittest discover -s tests -v
```

- Add a test for every new parser format, statistic or detector.
- Tests must be deterministic - no network, no wall clock, no randomness
  without a fixed seed.
- If you change the example logs, regenerate them with
  `python scripts/generate_examples.py` so they stay reproducible.

## Code style

- Follow PEP 8 and keep the existing structure (one concern per module).
- Use type hints and short docstrings that explain *why*, not just *what*.
- Prefer pure functions and plain data structures over hidden state.
- Keep the output of the report stable: tests assert on its sections.
- Do not commit generated reports (`report.md`, `anomalies.csv`) or
  `__pycache__` - they are already in `.gitignore`.

## Commit messages

Use short, imperative subjects, for example:

```
parser: accept nginx request_time suffix
anomaly: cap z-scores on zero-variance baselines
```

## Pull request checklist

- [ ] The change is focused on one topic.
- [ ] `python -m unittest discover -s tests -v` passes locally.
- [ ] New behavior is covered by tests.
- [ ] Documentation (`README.md`, docstrings) is updated.
- [ ] No new dependency was added.
- [ ] No secrets or real customer data are included in logs or fixtures -
      use synthetic data only.

## Reporting bugs

Open an issue with:

- what you ran (command line),
- what you expected,
- what happened instead (paste the output),
- your Python version and OS,
- a minimal synthetic log snippet that reproduces the problem.

## Security issues

Please do **not** open a public issue for security problems - see
[SECURITY.md](SECURITY.md).

## Code of conduct

By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).
