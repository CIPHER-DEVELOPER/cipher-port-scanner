import json
import os
import socket
from datetime import datetime

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 8080]


def check_port(host, port, timeout=3):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return "OPEN"
    except ConnectionRefusedError:
        return "CLOSED"
    except TimeoutError:
        return "TIMEOUT"
    except socket.gaierror:
        return "ERROR: hostname could not be resolved"
    except OSError as e:
        return "ERROR: " + str(e)
    finally:
        s.close()


def ask_yes_no(question):
    while True:
        answer = input(question + " (y/n): ").strip().lower()
        if answer == "y":
            return True
        if answer == "n":
            return False
        print("Please type y or n.")


def ask_target():
    while True:
        target = input("Target IP or hostname: ").strip()
        if target == "":
            print("Target cannot be empty.")
            continue
        try:
            ip = socket.gethostbyname(target)
        except (OSError, UnicodeError):
            print("Cannot resolve this target. Check the spelling and try again.")
            continue
        return target, ip


def ask_port(prompt):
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


def ask_mode():
    print("Choose scan type:")
    print("  1) Single port")
    print("  2) Common ports list")
    print("  3) Port range")
    while True:
        choice = input("Your choice (1/2/3): ").strip()
        if choice in ("1", "2", "3"):
            return choice
        print("Please type 1, 2 or 3.")


def ask_ports():
    mode = ask_mode()
    if mode == "1":
        return [ask_port("Port number (1-65535): ")]
    if mode == "2":
        return COMMON_PORTS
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


def ask_report_format():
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


def build_report(target, ip, scan_time, results):
    open_ports = [item["port"] for item in results if item["status"] == "OPEN"]
    report = {
        "target": target,
        "resolved_ip": ip,
        "scan_time": scan_time,
        "protocol": "TCP",
        "total_ports": len(results),
        "open_ports": open_ports,
        "results": results,
    }
    return report


def format_text_report(report):
    lines = []
    lines.append("=== TCP Port Scan Report ===")
    lines.append("Target        : " + report["target"])
    lines.append("Resolved IP   : " + report["resolved_ip"])
    lines.append("Scan time     : " + report["scan_time"])
    lines.append("Ports scanned : " + str(report["total_ports"]))
    lines.append("-" * 30)
    for item in report["results"]:
        lines.append(f"Port {item['port']:<6} {item['status']}")
    lines.append("-" * 30)
    if report["open_ports"]:
        lines.append("Open ports: " + str(report["open_ports"]))
    else:
        lines.append("No open ports found.")
    return "\n".join(lines) + "\n"


def save_report(report, file_format):
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = "scan_report_" + stamp + "." + file_format
    try:
        with open(filename, "w", encoding="utf-8") as f:
            if file_format == "json":
                json.dump(report, f, indent=2)
            else:
                f.write(format_text_report(report))
    except OSError as e:
        print("Could not save the report:", e)
        return
    print("Report saved:", os.path.abspath(filename))


def main():
    print("=== TCP Port Scanner ===")
    print("For authorized testing only.")
    if not ask_yes_no("Do you have permission to test the target?"):
        print("Scan cancelled.")
        return

    target, ip = ask_target()
    ports = ask_ports()
    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print()
    print("Scanning " + target + " (" + ip + ") - " + str(len(ports)) + " port(s)")
    print("-" * 30)

    results = []
    for port in ports:
        status = check_port(ip, port)
        results.append({"port": port, "status": status})
        print(f"Port {port:<6} {status}")

    open_ports = [item["port"] for item in results if item["status"] == "OPEN"]

    print("-" * 30)
    if open_ports:
        print("Open ports:", open_ports)
    else:
        print("No open ports found.")

    print()
    file_format = ask_report_format()
    if file_format is not None:
        report = build_report(target, ip, scan_time, results)
        save_report(report, file_format)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nStopped by user.")
