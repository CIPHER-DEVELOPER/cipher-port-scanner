# CIPHER Port Scanner

A beginner-friendly TCP port scanner written in Python, built in public by
**CIPHER DEVELOPER** as a first cybersecurity tool.

It checks ports on a target you own or have explicit permission to test, and
reports every port with a clear status. No external libraries — Python
standard library only.

> **Authorized testing only.** Use this tool only on systems you own or have
> explicit permission to test.

## Features

- Scan a **single port**, a **list of common ports**, or a **port range**
- **Interactive mode** (no arguments) or **CLI mode** for scripting/automation
- **Concurrent scanning** (default 50 workers) so large ranges finish fast
- **Service names** (e.g. `http`, `ssh`) next to each port
- IPv4 and IPv6 targets
- Clear status for every port:
  - `OPEN` — a connection was established
  - `CLOSED` — the target refused the connection
  - `TIMEOUT` — no response within the timeout (for example, filtered)
  - `ERROR` — something else went wrong (the message says what)
- Accepts an IP address or a hostname (resolved before scanning)
- Input validation with clear re-prompts — invalid input never crashes it
- Optional **report export** after the scan: `.txt` or `.json`, including the
  target, resolved IP, scan time, and every port with its status
- Permission confirmation before every scan

## Requirements

- Python 3.11+ (developed and tested on Windows 11 with Python 3.14;
  CI runs 3.11/3.12/3.13)
- Nothing to install — standard library only

## Usage

### Interactive mode

```bash
py scanner.py
```

On macOS/Linux, use `python3 scanner.py` instead.

The program asks, step by step:

1. Confirm you have permission to test the target
2. Enter the target IP or hostname
3. Choose the scan type: single port, common ports, or a range
4. After the scan, optionally save a TXT or JSON report

### CLI mode

```bash
# Specific ports and a range, with a JSON report
python3 scanner.py 127.0.0.1 --ports 22,80,8000-8010 --format json

# Common ports list, faster timeout, more workers
python3 scanner.py example-host --common --timeout 1 --workers 100

# Save the report to a chosen path
python3 scanner.py 127.0.0.1 --ports 80,443 --output my-report.json

python3 scanner.py --help     # all options
python3 scanner.py --version
```

In CLI mode the permission question is still asked unless you pass
`--yes`, which means: *I confirm I own this target or have explicit
permission to test it.*

## Example

Real output from testing on my own machine:

```text
=== TCP Port Scanner ===
For authorized testing only.
Do you have permission to test the target? (y/n): y
Target IP or hostname: 127.0.0.1
Choose scan type:
  1) Single port
  2) Common ports list
  3) Port range
Your choice (1/2/3): 1
Port number (1-65535): 135

Scanning 127.0.0.1 (127.0.0.1) - 1 port(s)
------------------------------
Port 135    OPEN
------------------------------
Open ports: [135]
```

## How it works

Ports are scanned concurrently (default 50 workers, `--workers` to change).
For each port, the scanner opens a TCP socket, tries to connect with a
timeout (3 seconds by default, `--timeout` to change), and classifies the
result from what happens: a successful connection is `OPEN`, a refused
connection is `CLOSED`, no answer in time is `TIMEOUT`, and anything else
is reported as `ERROR` with the system message in a `detail` field.
Results are collected as structured data first, then displayed and optionally
exported — so the screen, the TXT report, and the JSON report always agree.

## Limitations

- TCP connect scan only (no UDP, no SYN/stealth scan)
- No banner grabbing or version detection (service names are the
  well-known names for the port numbers, not proof of what is running)
- This is a learning tool, not a replacement for professional scanners
  like Nmap

## Development

```bash
pip install pytest ruff
ruff check . && ruff format --check .
pytest -q   # localhost only — tests never scan external hosts
```

CI (GitHub Actions) runs the same checks on Python 3.11/3.12/3.13 for
every push and pull request. See [CHANGELOG.md](CHANGELOG.md) for releases.

## Roadmap

This is tool #1 of CIPHER DEVELOPER, built piece by piece in public.
Planned next steps are published as they are finished and tested — nothing
here is promised before it works.

## License

MIT License. See the [LICENSE](LICENSE) file for details.
