"""CIPHER Port Scanner — a beginner-friendly TCP port scanner.

For authorized testing only: scan systems you own or have explicit
permission to test. Standard library only, no external dependencies.
"""

import argparse
import json
import os
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime

__version__ = "1.1.0"

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 8080]

DEFAULT_TIMEOUT = 3.0
DEFAULT_WORKERS = 50
MAX_WORKERS = 500


def service_name(port: int) -> str:
    """Return the well-known service name for a port, or '' if unknown."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""


def resolve_target(target: str) -> tuple[int, str]:
    """Resolve a hostname/IP to (address_family, ip). Supports IPv4 and IPv6.

    Raises OSError/UnicodeError if the target cannot be resolved.
    """
    infos = socket.getaddrinfo(target, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"Cannot resolve target: {target}")
    family, _, _, _, sockaddr = infos[0]
    return family, str(sockaddr[0])


def _check_port(
    host: str, port: int, timeout: float = DEFAULT_TIMEOUT, family: int = socket.AF_INET
) -> tuple[str, str]:
    """Connect to one port; return (status, detail)."""
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return "OPEN", ""
    except ConnectionRefusedError:
        return "CLOSED", ""
    except TimeoutError:
        return "TIMEOUT", ""
    except socket.gaierror:
        return "ERROR", "hostname could not be resolved"
    except OSError as exc:
        return "ERROR", str(exc)
    finally:
        sock.close()


def check_port(
    host: str, port: int, timeout: float = DEFAULT_TIMEOUT, family: int = socket.AF_INET
) -> str:
    """Return the status string for one port: OPEN/CLOSED/TIMEOUT/ERROR."""
    status, _detail = _check_port(host, port, timeout, family)
    return status


def scan_port(
    host: str, port: int, timeout: float = DEFAULT_TIMEOUT, family: int = socket.AF_INET
) -> dict:
    """Scan one port and return a structured result dict."""
    status, detail = _check_port(host, port, timeout, family)
    result = {"port": port, "status": status, "service": service_name(port)}
    if detail:
        result["detail"] = detail
    return result


def scan_ports(
    host: str,
    ports: list[int],
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    family: int = socket.AF_INET,
    on_result=None,
) -> list[dict]:
    """Scan ports concurrently; return results sorted by port.

    ``on_result`` (optional) is called with each result as it completes,
    so callers can show live progress.
    """
    results: list[dict] = []
    max_workers = max(1, min(workers, MAX_WORKERS, len(ports) or 1))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [
            pool.submit(scan_port, host, port, timeout, family) for port in ports
        ]
        for future in as_completed(futures):
            result = future.result()
            results.append(result)
            if on_result is not None:
                on_result(result)
    results.sort(key=lambda item: item["port"])
    return results


def parse_ports(spec: str) -> list[int]:
    """Parse a port spec like '22,80,8000-8010' into a sorted unique list.

    Raises ValueError with a clear message on invalid input.
    """
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"Invalid port spec: {spec!r} (empty item)")
        if "-" in part:
            start_text, _, end_text = part.partition("-")
            try:
                start, end = int(start_text), int(end_text)
            except ValueError:
                raise ValueError(f"Invalid port range: {part!r}") from None
            if start > end:
                raise ValueError(f"Invalid port range: {part!r} (start > end)")
            candidates = range(start, end + 1)
        else:
            try:
                candidates = [int(part)]
            except ValueError:
                raise ValueError(f"Invalid port: {part!r}") from None
        for port in candidates:
            if not 1 <= port <= 65535:
                raise ValueError(f"Port must be between 1 and 65535: {port}")
            ports.add(port)
    if not ports:
        raise ValueError("No ports given")
    return sorted(ports)


def ask_yes_no(question: str) -> bool:
    """Ask a yes/no question until the user answers y or n."""
    while True:
        answer = input(question + " (y/n): ").strip().lower()
        if answer == "y":
            return True
        if answer == "n":
            return False
        print("Please type y or n.")


def ask_target() -> tuple[str, int, str]:
    """Ask for a target until it resolves; return (target, family, ip)."""
    while True:
        target = input("Target IP or hostname: ").strip()
        if target == "":
            print("Target cannot be empty.")
            continue
        try:
            family, ip = resolve_target(target)
        except (OSError, UnicodeError):
            print("Cannot resolve this target. Check the spelling and try again.")
            continue
        return target, family, ip


def ask_port(prompt: str) -> int:
    """Ask for one valid port number."""
    while True:
        text = input(prompt).strip()
        try:
            number = int(text)
        except ValueError:
            print("Please enter a whole number.")
            continue
        if 1 <= number <= 65535:
            return number
        print("Port must be between 1 and 65535.")


def ask_mode() -> str:
    """Ask which scan type to run: 1 single, 2 common list, 3 range."""
    print("Choose scan type:")
    print("  1) Single port")
    print("  2) Common ports list")
    print("  3) Port range")
    while True:
        choice = input("Your choice (1/2/3): ").strip()
        if choice in ("1", "2", "3"):
            return choice
        print("Please type 1, 2 or 3.")


def ask_ports() -> list[int]:
    """Ask for the ports to scan, based on the chosen mode."""
    mode = ask_mode()
    if mode == "1":
        return [ask_port("Port number (1-65535): ")]
    if mode == "2":
        return list(COMMON_PORTS)
    while True:
        start = ask_port("Start port: ")
        end = ask_port("End port: ")
        if start > end:
            print("Start port must not be bigger than end port.")
            continue
        count = end - start + 1
        if count > 100:
            question = str(count) + " ports may take a long time. Continue?"
            if not ask_yes_no(question):
                continue
        return list(range(start, end + 1))


def ask_report_format() -> str | None:
    """Ask whether to save a report, and in which format."""
    print("Save a report?")
    print("  1) Text file (.txt)")
    print("  2) JSON file (.json)")
    print("  3) No, thanks")
    while True:
        choice = input("Your choice (1/2/3): ").strip()
        if choice == "1":
            return "txt"
        if choice == "2":
            return "json"
        if choice == "3":
            return None
        print("Please type 1, 2 or 3.")


def build_report(target: str, ip: str, scan_time: str, results: list[dict]) -> dict:
    """Build the structured report dict shared by screen, TXT, and JSON."""
    open_ports = [item["port"] for item in results if item["status"] == "OPEN"]
    return {
        "target": target,
        "resolved_ip": ip,
        "scan_time": scan_time,
        "protocol": "TCP",
        "total_ports": len(results),
        "open_ports": open_ports,
        "results": results,
    }


def format_result_line(item: dict) -> str:
    """Format one result as a console/report line."""
    line = f"Port {item['port']:<6} {item['status']:<8}"
    service = item.get("service", "")
    if service:
        line += f" {service}"
    detail = item.get("detail", "")
    if detail:
        line += f" ({detail})"
    return line.rstrip()


def format_text_report(report: dict) -> str:
    """Render a report dict as plain text."""
    lines = []
    lines.append("=== TCP Port Scan Report ===")
    lines.append("Target        : " + report["target"])
    lines.append("Resolved IP   : " + report["resolved_ip"])
    lines.append("Scan time     : " + report["scan_time"])
    lines.append("Ports scanned : " + str(report["total_ports"]))
    lines.append("-" * 30)
    for item in report["results"]:
        lines.append(format_result_line(item))
    lines.append("-" * 30)
    if report["open_ports"]:
        lines.append("Open ports: " + str(report["open_ports"]))
    else:
        lines.append("No open ports found.")
    return "\n".join(lines) + "\n"


def save_report(
    report: dict, file_format: str, output: str | None = None
) -> str | None:
    """Save a report to a file; return the absolute path or None on error."""
    if output:
        filename = output
    else:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        filename = "scan_report_" + stamp + "." + file_format
    try:
        with open(filename, "w", encoding="utf-8") as f:
            if file_format == "json":
                json.dump(report, f, indent=2)
            else:
                f.write(format_text_report(report))
    except OSError as exc:
        print("Could not save the report:", exc)
        return None
    path = os.path.abspath(filename)
    print("Report saved:", path)
    return path


def run_scan(
    target: str,
    family: int,
    ip: str,
    ports: list[int],
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
) -> tuple[str, list[dict]]:
    """Run a scan with live progress output; return (scan_time, results)."""
    scan_time = datetime.now(UTC).astimezone().isoformat(timespec="seconds")
    print()
    print("Scanning " + target + " (" + ip + ") - " + str(len(ports)) + " port(s)")
    print("-" * 30)
    results = scan_ports(
        ip,
        ports,
        timeout=timeout,
        workers=workers,
        family=family,
        on_result=lambda item: print(format_result_line(item)),
    )
    open_ports = [item["port"] for item in results if item["status"] == "OPEN"]
    print("-" * 30)
    if open_ports:
        print("Open ports:", open_ports)
    else:
        print("No open ports found.")
    return scan_time, results


def interactive_main() -> int:
    """Original step-by-step interactive flow (no CLI arguments)."""
    print("=== TCP Port Scanner ===")
    print("For authorized testing only.")
    if not ask_yes_no("Do you have permission to test the target?"):
        print("Scan cancelled.")
        return 0

    target, family, ip = ask_target()
    ports = ask_ports()
    scan_time, results = run_scan(target, family, ip, ports)

    print()
    file_format = ask_report_format()
    if file_format is not None:
        report = build_report(target, ip, scan_time, results)
        save_report(report, file_format)
    return 0


def _positive_float(text: str) -> float:
    value = float(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return value


def _bounded_workers(text: str) -> int:
    value = int(text)
    if not 1 <= value <= MAX_WORKERS:
        raise argparse.ArgumentTypeError(f"must be between 1 and {MAX_WORKERS}")
    return value


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments. No arguments at all means interactive mode."""
    parser = argparse.ArgumentParser(
        prog="scanner.py",
        description="TCP port scanner. Authorized testing only: scan systems "
        "you own or have explicit permission to test. "
        "Run with no arguments for interactive mode.",
    )
    parser.add_argument("target", nargs="?", help="Target IP or hostname")
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--ports",
        help="Ports to scan, e.g. '22,80,443' or '8000-8010' or '22,8000-8010'",
    )
    group.add_argument(
        "--common", action="store_true", help="Scan the common ports list"
    )
    parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=DEFAULT_TIMEOUT,
        help=f"Timeout per port in seconds (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--workers",
        type=_bounded_workers,
        default=DEFAULT_WORKERS,
        help=f"Concurrent workers, 1-{MAX_WORKERS} (default: {DEFAULT_WORKERS})",
    )
    parser.add_argument(
        "--format",
        choices=["txt", "json", "none"],
        default="none",
        help="Save a report in this format (default: none)",
    )
    parser.add_argument(
        "--output",
        help="Report file path (format inferred from extension unless --format is set)",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Confirm you have permission to test the target (skips the prompt)",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    args = parser.parse_args(argv)
    if args.target is not None and not args.ports and not args.common:
        parser.error("choose --ports or --common (or run with no arguments)")
    if args.target is None and (args.ports or args.common):
        parser.error("a target is required with --ports/--common")
    return args


def cli_main(args: argparse.Namespace) -> int:
    """Run a scan from parsed CLI arguments."""
    print("=== TCP Port Scanner ===")
    print("For authorized testing only.")
    if not args.yes and not ask_yes_no("Do you have permission to test the target?"):
        print("Scan cancelled.")
        return 0

    try:
        family, ip = resolve_target(args.target)
    except (OSError, UnicodeError):
        print(f"Cannot resolve target: {args.target}", file=sys.stderr)
        return 2

    if args.common:
        ports = list(COMMON_PORTS)
    else:
        try:
            ports = parse_ports(args.ports)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2

    scan_time, results = run_scan(
        args.target, family, ip, ports, timeout=args.timeout, workers=args.workers
    )

    file_format = args.format
    if args.output and file_format == "none":
        file_format = "json" if args.output.lower().endswith(".json") else "txt"
    if file_format != "none":
        report = build_report(args.target, ip, scan_time, results)
        save_report(report, file_format, output=args.output)
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry point: no arguments = interactive, otherwise CLI mode."""
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        return interactive_main()
    return cli_main(parse_args(argv))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        print("\nStopped by user.")
