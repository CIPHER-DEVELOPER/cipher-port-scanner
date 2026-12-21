# Changelog

## v1.1.0

- CLI mode with `argparse`: `scanner.py <target> --ports 22,80,8000-8010`
  or `--common`, plus `--timeout`, `--workers`, `--format {txt,json,none}`,
  `--output`, `--yes`, and `--version`. Running with no arguments keeps the
  original interactive flow unchanged.
- Concurrent scanning with `ThreadPoolExecutor` (default 50 workers);
  results are printed as they complete and sorted by port in reports.
- Service names (e.g. `http`, `ssh`) shown in console output and reports
  via a new `service` field; existing report fields are unchanged.
- Structured results: `status` is always one of OPEN/CLOSED/TIMEOUT/ERROR,
  with an optional `detail` field for error messages.
- IPv6 targets supported via `getaddrinfo` (IPv4 behavior unchanged).
- Report filenames include microseconds (no same-second collisions) and
  `scan_time` is timezone-aware ISO 8601.
- Type hints and docstrings on public functions.
- Test suite (`tests/test_scanner.py`, pytest, localhost only) and CI
  (GitHub Actions: Python 3.11/3.12/3.13, ruff check + format, pytest).

## v1.0.0

- First release: interactive TCP connect scanner (single port, common
  ports, or port range), OPEN/CLOSED/TIMEOUT/ERROR states, TXT/JSON report
  export, permission confirmation before every scan. Standard library only.
