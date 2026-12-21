"""Tests for scanner.py. Localhost only — never scans external hosts."""

import json
import socket
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import scanner

SCANNER_PY = Path(__file__).resolve().parent.parent / "scanner.py"


@pytest.fixture()
def listener():
    """A listening socket on 127.0.0.1 with an ephemeral port."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    yield srv.getsockname()[1]
    srv.close()


@pytest.fixture()
def closed_port():
    """A port on 127.0.0.1 that is (almost certainly) closed."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_open_port(listener):
    assert scanner.check_port("127.0.0.1", listener, timeout=2) == "OPEN"
    result = scanner.scan_port("127.0.0.1", listener, timeout=2)
    assert result["status"] == "OPEN"
    assert result["port"] == listener
    assert "service" in result


def test_closed_port(closed_port):
    assert scanner.check_port("127.0.0.1", closed_port, timeout=2) == "CLOSED"


def test_scan_ports_sorted_and_concurrent(listener, closed_port):
    ports = [closed_port, listener]
    results = scanner.scan_ports("127.0.0.1", ports, timeout=2, workers=4)
    assert [r["port"] for r in results] == sorted(ports)
    by_port = {r["port"]: r["status"] for r in results}
    assert by_port[listener] == "OPEN"
    assert by_port[closed_port] == "CLOSED"


def test_ipv6_loopback():
    try:
        srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        srv.bind(("::1", 0))
        srv.listen(1)
    except OSError:
        pytest.skip("IPv6 loopback not available")
    port = srv.getsockname()[1]
    try:
        family, ip = scanner.resolve_target("::1")
        assert family == socket.AF_INET6
        assert scanner.check_port(ip, port, timeout=2, family=family) == "OPEN"
    finally:
        srv.close()


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("80", [80]),
        ("22,80,443", [22, 80, 443]),
        ("8000-8002", [8000, 8001, 8002]),
        ("22,8000-8001,80", [22, 80, 8000, 8001]),
        ("80,80,443", [80, 443]),
        (" 22 , 80 ", [22, 80]),
    ],
)
def test_parse_ports_valid(spec, expected):
    assert scanner.parse_ports(spec) == expected


@pytest.mark.parametrize(
    "spec",
    ["", "abc", "0", "65536", "90-80", "80-", "-80", "22,,80", "1.5"],
)
def test_parse_ports_invalid(spec):
    with pytest.raises(ValueError):
        scanner.parse_ports(spec)


def test_service_name_known_and_unknown():
    assert scanner.service_name(80) == "http"
    assert isinstance(scanner.service_name(59999), str)


def test_build_and_format_report():
    results = [
        {"port": 80, "status": "OPEN", "service": "http"},
        {"port": 81, "status": "CLOSED", "service": ""},
        {"port": 82, "status": "ERROR", "service": "", "detail": "boom"},
    ]
    report = scanner.build_report(
        "127.0.0.1", "127.0.0.1", "2026-01-01T00:00:00+02:00", results
    )
    assert report["open_ports"] == [80]
    assert report["total_ports"] == 3
    assert report["protocol"] == "TCP"
    text = scanner.format_text_report(report)
    assert "Port 80" in text and "OPEN" in text and "http" in text
    assert "boom" in text
    assert "Open ports: [80]" in text
    json.dumps(report)  # must stay JSON-serializable


def test_save_report_json(tmp_path):
    report = scanner.build_report("127.0.0.1", "127.0.0.1", "t", [])
    out = tmp_path / "report.json"
    path = scanner.save_report(report, "json", output=str(out))
    assert path == str(out)
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["target"] == "127.0.0.1"


def test_permission_refusal_interactive(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda _prompt="": "n")
    assert scanner.main([]) == 0
    assert "Scan cancelled." in capsys.readouterr().out


def test_cli_args_validation():
    args = scanner.parse_args(["127.0.0.1", "--ports", "80,443", "--yes"])
    assert args.target == "127.0.0.1"
    assert args.yes is True
    with pytest.raises(SystemExit):
        scanner.parse_args(["127.0.0.1", "--workers", "0", "--common"])
    with pytest.raises(SystemExit):
        scanner.parse_args(["127.0.0.1", "--timeout", "-1", "--common"])
    with pytest.raises(SystemExit):
        scanner.parse_args(["127.0.0.1"])  # no --ports/--common
    with pytest.raises(SystemExit):
        scanner.parse_args(["127.0.0.1", "--ports", "80", "--common"])


def test_cli_subprocess_open_and_closed(listener, closed_port):
    proc = subprocess.run(
        [
            sys.executable,
            str(SCANNER_PY),
            "127.0.0.1",
            "--ports",
            f"{listener},{closed_port}",
            "--timeout",
            "2",
            "--yes",
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0
    assert f"Port {listener}" in proc.stdout and "OPEN" in proc.stdout
    assert f"Port {closed_port}" in proc.stdout and "CLOSED" in proc.stdout


def test_cli_subprocess_permission_prompt_refusal(listener):
    proc = subprocess.run(
        [sys.executable, str(SCANNER_PY), "127.0.0.1", "--ports", str(listener)],
        input="n\n",
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0
    assert "Scan cancelled." in proc.stdout


def test_version_flag():
    proc = subprocess.run(
        [sys.executable, str(SCANNER_PY), "--version"],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0
    assert scanner.__version__ in proc.stdout
