import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from .ai_analyst import analyze_alert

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
    analyst_results = []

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
                protocol = event.get("proto", "Unknown")
                src_port = event.get("src_port", "Unknown")
                dest_port = event.get("dest_port", "Unknown")

                severity_counts[severity] += 1
                source_ips[src_ip] += 1
                destination_ips[dest_ip] += 1

                alert_details.append(
                    f"Signature: {alert.get('signature', 'Unknown')}\n"
                    f"Rule Severity: {severity}\n"
                    f"Source: {src_ip}:{src_port}\n"
                    f"Destination: {dest_ip}:{dest_port}\n"
                    f"Category: {alert.get('category', 'Unknown')}\n"
                    f"Protocol: {protocol}\n"
                )

                analyst_input = {
                    "signature": alert.get("signature", "Unknown"),
                    "category": alert.get("category", "Unknown"),
                    "severity": alert.get("severity", 0),
                    "src_ip": src_ip,
                    "dest_ip": dest_ip,
                    "src_port": src_port,
                    "dest_port": dest_port,
                    "protocol": protocol
                }

                analysis = analyze_alert(analyst_input)
                analyst_results.append(analysis)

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
        "=== SURICATA SEVERITY BREAKDOWN ==="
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

    report.append("\n=== AI ANALYST ASSESSMENTS ===")
    report.append(
        "Note: Confidence measures rule-match confidence, "
        "not the probability of malicious activity."
    )

    for index, result in enumerate(analyst_results, start=1):
        report.extend([
            f"\nAlert #{index}",
            f"Signature: {result['signature']}",
            f"Assessment: {result['assessment']}",
            f"Rule-Match Confidence: {result['confidence']}",
            f"AI Risk Score: {result['risk_score']}/100",
            f"AI Risk Level: {result['risk_level']}",
            "Evidence:"
        ])

        for evidence_item in result["evidence"]:
            report.append(f"- {evidence_item}")

        report.append("Risk Findings:")
        for finding in result["risk_findings"]:
            report.append(f"- {finding}")

        report.extend([
            f"Explanation: {result['explanation']}",
            f"Recommendation: {result['recommendation']}"
        ])

    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
    REPORT_FILE.write_text("\n".join(report) + "\n")

    print("=== EMPIRE SENTINEL AI ===")
    print(f"Total events: {total_events}")
    print(f"Alerts: {alerts}")
    print(f"Flows: {flows}")

    print("\n=== SURICATA SEVERITY BREAKDOWN ===")
    for level in ["HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
        print(f"{level}: {severity_counts[level]}")

    print("\n=== AI ANALYST RESULTS ===")

    for index, result in enumerate(analyst_results, start=1):
        print(f"\nAlert #{index}")
        print(f"Signature: {result['signature']}")
        print(f"Assessment: {result['assessment']}")
        print(f"Rule-Match Confidence: {result['confidence']}")
        print(f"AI Risk Score: {result['risk_score']}/100")
        print(f"AI Risk Level: {result['risk_level']}")

        print("Evidence:")
        for evidence_item in result["evidence"]:
            print(f"- {evidence_item}")

        print("Risk Findings:")
        for finding in result["risk_findings"]:
            print(f"- {finding}")

        print(f"Explanation: {result['explanation']}")
        print(f"Recommendation: {result['recommendation']}")

    print("\nSecurity report saved:", REPORT_FILE)


if __name__ == "__main__":
    analyze_logs()

import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from .ai_analyst import analyze_alert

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
    analyst_results = []

    try:
        file = open(LOG_FILE, "r")
    except FileNotFoundError:
        print(f"ERROR: Suricata log file not found: {LOG_FILE}")
        return
    except PermissionError:
        print(f"ERROR: Permission denied when accessing: {LOG_FILE}")
        return

    with file:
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
                protocol = event.get("proto", "Unknown")
                src_port = event.get("src_port", "Unknown")
                dest_port = event.get("dest_port", "Unknown")

                severity_counts[severity] += 1
                source_ips[src_ip] += 1
                destination_ips[dest_ip] += 1

                alert_details.append(
                    f"Signature: {alert.get('signature', 'Unknown')}\n"
                    f"Rule Severity: {severity}\n"
                    f"Source: {src_ip}:{src_port}\n"
                    f"Destination: {dest_ip}:{dest_port}\n"
                    f"Category: {alert.get('category', 'Unknown')}\n"
                    f"Protocol: {protocol}\n"
                )

                analyst_input = {
                    "signature": alert.get("signature", "Unknown"),
                    "category": alert.get("category", "Unknown"),
                    "severity": alert.get("severity", 0),
                    "src_ip": src_ip,
                    "dest_ip": dest_ip,
                    "src_port": src_port,
                    "dest_port": dest_port,
                    "protocol": protocol
                }

                analysis = analyze_alert(analyst_input)
                analyst_results.append(analysis)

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
        "=== SURICATA SEVERITY BREAKDOWN ==="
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

    report.append("\n=== AI ANALYST ASSESSMENTS ===")
    report.append(
        "Note: Confidence measures rule-match confidence, "
        "not the probability of malicious activity."
    )

    for index, result in enumerate(analyst_results, start=1):
        report.extend([
            f"\nAlert #{index}",
            f"Signature: {result['signature']}",
            f"Assessment: {result['assessment']}",
            f"Rule-Match Confidence: {result['confidence']}",
            f"AI Risk Score: {result['risk_score']}/100",
            f"AI Risk Level: {result['risk_level']}",
            "Evidence:"
        ])

        for evidence_item in result["evidence"]:
            report.append(f"- {evidence_item}")

        report.append("Risk Findings:")
        for finding in result["risk_findings"]:
            report.append(f"- {finding}")

        report.extend([
            f"Explanation: {result['explanation']}",
            f"Recommendation: {result['recommendation']}"
        ])

    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
    REPORT_FILE.write_text("\n".join(report) + "\n")

    print("=== EMPIRE SENTINEL AI ===")
    print(f"Total events: {total_events}")
    print(f"Alerts: {alerts}")
    print(f"Flows: {flows}")

    print("\n=== SURICATA SEVERITY BREAKDOWN ===")
    for level in ["HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
        print(f"{level}: {severity_counts[level]}")

    print("\n=== AI ANALYST RESULTS ===")

    for index, result in enumerate(analyst_results, start=1):
        print(f"\nAlert #{index}")
        print(f"Signature: {result['signature']}")
        print(f"Assessment: {result['assessment']}")
        print(f"Rule-Match Confidence: {result['confidence']}")
        print(f"AI Risk Score: {result['risk_score']}/100")
        print(f"AI Risk Level: {result['risk_level']}")

        print("Evidence:")
        for evidence_item in result["evidence"]:
            print(f"- {evidence_item}")

        print("Risk Findings:")
        for finding in result["risk_findings"]:
            print(f"- {finding}")

        print(f"Explanation: {result['explanation']}")
        print(f"Recommendation: {result['recommendation']}")

    print("\nSecurity report saved:", REPORT_FILE)


if __name__ == "__main__":
    analyze_logs()
