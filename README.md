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

- Python 3 (developed and tested on Windows 11 with Python 3.14)
- Nothing to install — standard library only (`socket`, `json`, `os`,
  `datetime`)

## Usage

```bash
py scanner.py
```

On macOS/Linux, use `python3 scanner.py` instead.

The program asks, step by step:

1. Confirm you have permission to test the target
2. Enter the target IP or hostname
3. Choose the scan type: single port, common ports, or a range
4. After the scan, optionally save a TXT or JSON report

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

For each port, the scanner opens a TCP socket, tries to connect with a
3-second timeout, and classifies the result from what happens: a successful
connection is `OPEN`, a refused connection is `CLOSED`, no answer in time is
`TIMEOUT`, and anything else is reported as `ERROR` with the system message.
Results are collected as structured data first, then displayed and optionally
exported — so the screen, the TXT report, and the JSON report always agree.

## Limitations

- TCP connect scan only (no UDP, no SYN/stealth scan)
- IPv4 targets
- Ports are scanned one at a time, so large ranges take a while
- This is a learning tool, not a replacement for professional scanners
  like Nmap

## Roadmap

This is tool #1 of CIPHER DEVELOPER, built piece by piece in public.
Planned next steps are published as they are finished and tested — nothing
here is promised before it works.

## License

MIT License. See the [LICENSE](LICENSE) file for details.
