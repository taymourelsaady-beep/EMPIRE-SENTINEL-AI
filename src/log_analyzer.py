import json
from collections import Counter
from datetime import datetime
from pathlib import Path

LOG_FILE = "/var/log/suricata/eve.json"
REPORT_FILE = Path("reports/security_report.txt")


def classify_severity(severity):
    if severity == 1:
        return "HIGH"
    elif severity == 2:
        return "MEDIUM"
    elif severity == 3:
        return "LOW"
    return "UNKNOWN"


def analyze_logs():
    total_events = 0
    alerts = 0
    flows = 0

    severity_counts = Counter()
    source_ips = Counter()
    destination_ips = Counter()
    alert_details = []

    with open(LOG_FILE, "r") as file:
        for line in file:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            total_events += 1
            event_type = event.get("event_type")

            if event_type == "alert":
                alerts += 1
                alert = event.get("alert", {})

                severity = classify_severity(alert.get("severity"))
                src_ip = event.get("src_ip", "Unknown")
                dest_ip = event.get("dest_ip", "Unknown")

                severity_counts[severity] += 1
                source_ips[src_ip] += 1
                destination_ips[dest_ip] += 1

                alert_details.append(
                    f"Signature: {alert.get('signature', 'Unknown')}\n"
                    f"Rule Severity: {severity}\n"
                    f"Source: {src_ip}\n"
                    f"Destination: {dest_ip}\n"
                    f"Category: {alert.get('category', 'Unknown')}\n"
                )

            elif event_type == "flow":
                flows += 1

    report = [
        "=== EMPIRE SENTINEL AI SECURITY REPORT ===",
        f"Generated: {datetime.now().astimezone()}",
        "",
        f"Total events: {total_events}",
        f"Total alerts: {alerts}",
        f"Flow events: {flows}",
        "",
        "=== RISK BREAKDOWN ==="
    ]

    for level in ["HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
        report.append(f"{level}: {severity_counts[level]}")

    report.append("\n=== TOP SOURCE IPs ===")
    for ip, count in source_ips.most_common(5):
        report.append(f"{ip}: {count} alerts")

    report.append("\n=== TOP DESTINATION IPs ===")
    for ip, count in destination_ips.most_common(5):
        report.append(f"{ip}: {count} alerts")

    report.append("\n=== ALERT DETAILS ===")
    report.extend(alert_details)

    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
    REPORT_FILE.write_text("\n".join(report) + "\n")

    print("=== EMPIRE SENTINEL AI ===")
    print(f"Total events: {total_events}")
    print(f"Alerts: {alerts}")
    print(f"Flows: {flows}")

    print("\n=== RISK BREAKDOWN ===")
    for level in ["HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
        print(f"{level}: {severity_counts[level]}")

    print("\n=== TOP SOURCE IPs ===")
    for ip, count in source_ips.most_common(5):
        print(f"{ip}: {count}")

    print("\n=== TOP DESTINATION IPs ===")
    for ip, count in destination_ips.most_common(5):
        print(f"{ip}: {count}")

    print("\nSecurity report saved:", REPORT_FILE)


if __name__ == "__main__":
    analyze_logs()
