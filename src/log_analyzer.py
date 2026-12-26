
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from .ai_analyst import analyze_alert
from .behavior_analyzer import (
    detect_source_ip_spikes,
    detect_destination_port_diversity,
    detect_protocol_diversity,
    detect_time_window_alert_spikes,
    correlate_behavior_anomalies,
)


LOG_FILE = "/var/log/suricata/eve.json"
REPORT_FILE = Path("reports/security_report.txt")


def classify_severity(severity):
    """Convert Suricata severity numbers into readable labels."""

    if severity == 1:
        return "HIGH"
    elif severity == 2:
        return "MEDIUM"
    elif severity == 3:
        return "LOW"

    return "UNKNOWN"


def analyze_logs():
    """Analyze Suricata events and generate a security report."""

    total_events = 0
    alerts = 0
    flows = 0

    severity_counts = Counter()
    source_ips = Counter()
    destination_ips = Counter()

    alert_details = []
    analyst_results = []
    behavioral_events = []

    try:
        with open(LOG_FILE, "r", encoding="utf-8") as file:
            for line in file:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue

                if not isinstance(event, dict):
                    continue

                total_events += 1
                event_type = event.get("event_type")

                if event_type == "alert":
                    alerts += 1

                    alert = event.get("alert", {})

                    if not isinstance(alert, dict):
                        alert = {}

                    severity = classify_severity(
                        alert.get("severity")
                    )

                    src_ip = event.get("src_ip", "Unknown")
                    dest_ip = event.get("dest_ip", "Unknown")
                    protocol = event.get("proto", "Unknown")
                    src_port = event.get("src_port", "Unknown")
                    dest_port = event.get("dest_port", "Unknown")

                    severity_counts[severity] += 1
                    source_ips[src_ip] += 1
                    destination_ips[dest_ip] += 1

                    # Preserve the original event, including timestamp.
                    behavioral_events.append(event)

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
                        "protocol": protocol,
                    }

                    analysis = analyze_alert(analyst_input)
                    analyst_results.append(analysis)

                elif event_type == "flow":
                    flows += 1

    except FileNotFoundError:
        print(f"ERROR: Suricata log file not found: {LOG_FILE}")
        return

    except PermissionError:
        print(f"ERROR: Permission denied when accessing: {LOG_FILE}")
        return

    # Mission 1: Source IP alert-frequency detection.

    source_ip_anomalies = detect_source_ip_spikes(
        behavioral_events
    )

    # Mission 2: Destination port diversity detection.

    port_diversity_anomalies = detect_destination_port_diversity(
        behavioral_events
    )

    # Mission 3: Protocol diversity detection.

    protocol_diversity_anomalies = detect_protocol_diversity(
        behavioral_events
    )

    # Mission 4: Time-window alert spike detection.

    time_window_anomalies = detect_time_window_alert_spikes(
        behavioral_events
    )

    # Mission 5: Correlate behavioral anomalies by source IP.

    all_behavioral_findings = (
        source_ip_anomalies
        + port_diversity_anomalies
        + protocol_diversity_anomalies
        + time_window_anomalies
    )

    correlated_anomalies = correlate_behavior_anomalies(
        all_behavioral_findings
    )

    # Build security report.

    report = [
        "=== EMPIRE SENTINEL AI SECURITY REPORT ===",
        f"Generated: {datetime.now().astimezone()}",
        "",
        f"Total events: {total_events}",
        f"Total alerts: {alerts}",
        f"Flow events: {flows}",
        "",
        "=== SURICATA SEVERITY BREAKDOWN ===",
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

    # AI analyst assessments.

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
            "Evidence:",
        ])

        for evidence_item in result["evidence"]:
            report.append(f"- {evidence_item}")

        report.append("Risk Findings:")

        for finding in result["risk_findings"]:
            report.append(f"- {finding}")

        report.extend([
            f"Explanation: {result['explanation']}",
            f"Recommendation: {result['recommendation']}",
        ])

    # Mission 1 report.

    report.append("\n=== BEHAVIORAL ANOMALY DETECTION ===")
    report.append(
        "Mission 1: Source IP alert-frequency detection."
    )
    report.append(
        "Note: Anomalies indicate unusual activity, "
        "not proof of malicious behavior."
    )

    if source_ip_anomalies:
        for anomaly in source_ip_anomalies:
            report.extend([
                "",
                f"Source IP: {anomaly['source_ip']}",
                f"Alert Count: {anomaly['alert_count']}",
                f"Anomaly Severity: {anomaly['severity']}",
                f"Anomaly Type: {anomaly['anomaly_type']}",
                f"Explanation: {anomaly['explanation']}",
            ])
    else:
        report.append("No source IP alert spikes detected.")

    # Mission 2 report.

    report.append("\n=== DESTINATION PORT DIVERSITY DETECTION ===")
    report.append(
        "Mission 2: Detection of source IPs generating alerts "
        "across multiple unique destination ports."
    )
    report.append(
        "Note: This is a scanning-like behavior indicator, "
        "not proof of port scanning or malicious activity."
    )

    if port_diversity_anomalies:
        for anomaly in port_diversity_anomalies:
            report.extend([
                "",
                f"Source IP: {anomaly['source_ip']}",
                f"Unique Destination Ports: "
                f"{anomaly['unique_port_count']}",
                f"Destination Ports: "
                f"{', '.join(map(str, anomaly['destination_ports']))}",
                f"Anomaly Severity: {anomaly['severity']}",
                f"Anomaly Type: {anomaly['anomaly_type']}",
                f"Explanation: {anomaly['explanation']}",
            ])
    else:
        report.append(
            "No destination port diversity anomalies detected."
        )

    # Mission 3 report.

    report.append("\n=== PROTOCOL DIVERSITY DETECTION ===")
    report.append(
        "Mission 3: Detection of source IPs generating alerts "
        "across multiple network protocols."
    )
    report.append(
        "Note: Protocol diversity can indicate unusual behavior, "
        "but does not prove malicious activity."
    )

    if protocol_diversity_anomalies:
        for anomaly in protocol_diversity_anomalies:
            report.extend([
                "",
                f"Source IP: {anomaly['source_ip']}",
                f"Unique Protocols: "
                f"{anomaly['unique_protocol_count']}",
                f"Protocols: {', '.join(anomaly['protocols'])}",
                f"Anomaly Severity: {anomaly['severity']}",
                f"Anomaly Type: {anomaly['anomaly_type']}",
                f"Explanation: {anomaly['explanation']}",
            ])
    else:
        report.append(
            "No protocol diversity anomalies detected."
        )

    # Mission 4 report.

    report.append("\n=== TIME-WINDOW ALERT SPIKE DETECTION ===")
    report.append(
        "Mission 4: Detection of unusually high alert frequency "
        "within a defined time window."
    )
    report.append(
        "Note: A time-window spike is a behavioral indicator, "
        "not proof of malicious activity."
    )

    if time_window_anomalies:
        for anomaly in time_window_anomalies:
            report.extend([
                "",
                f"Source IP: {anomaly['source_ip']}",
                f"Alert Count: {anomaly['alert_count']}",
                f"Window Duration: {anomaly['window_seconds']} seconds",
                f"Window Start: {anomaly['window_start']}",
                f"Window End: {anomaly['window_end']}",
                f"Anomaly Severity: {anomaly['severity']}",
                f"Anomaly Type: {anomaly['anomaly_type']}",
                f"Explanation: {anomaly['explanation']}",
            ])
    else:
        report.append(
            "No time-window alert spikes detected."
        )

    # Mission 5 report.

    report.append("\n=== BEHAVIORAL CORRELATION ===")
    report.append(
        "Mission 5: Correlation of multiple behavioral anomalies "
        "belonging to the same source IP."
    )
    report.append(
        "Note: Combined risk scores are rule-based indicators, "
        "not probabilities of compromise."
    )

    if correlated_anomalies:
        for result in correlated_anomalies:
            report.extend([
                "",
                f"Source IP: {result['source_ip']}",
                f"Anomaly Count: {result['anomaly_count']}",
                f"Anomaly Types: "
                f"{', '.join(result['anomaly_types'])}",
                f"Combined Risk Score: {result['risk_score']}/100",
                f"Combined Risk Level: {result['risk_level']}",
                "Correlated Findings:",
            ])

            for finding in result["findings"]:
                report.append(
                    f"- {finding['anomaly_type']} "
                    f"({finding['severity']}, "
                    f"{finding['risk_points']} points)"
                )
    else:
        report.append(
            "No behavioral anomalies available for correlation."
        )

    # Save report.

    REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
    REPORT_FILE.write_text(
        "\n".join(report) + "\n",
        encoding="utf-8"
    )

    # Terminal output.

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

    print("\n=== BEHAVIORAL ANOMALY DETECTION ===")

    if source_ip_anomalies:
        for anomaly in source_ip_anomalies:
            print(
                f"{anomaly['source_ip']}: "
                f"{anomaly['alert_count']} alerts "
                f"({anomaly['severity']})"
            )
    else:
        print("No source IP alert spikes detected.")

    print("\n=== DESTINATION PORT DIVERSITY DETECTION ===")

    if port_diversity_anomalies:
        for anomaly in port_diversity_anomalies:
            print(
                f"{anomaly['source_ip']}: "
                f"{anomaly['unique_port_count']} unique destination ports "
                f"({anomaly['severity']})"
            )
            print(
                "Ports:",
                ", ".join(map(str, anomaly["destination_ports"])),
            )
    else:
        print("No destination port diversity anomalies detected.")

    print("\n=== PROTOCOL DIVERSITY DETECTION ===")

    if protocol_diversity_anomalies:
        for anomaly in protocol_diversity_anomalies:
            print(
                f"{anomaly['source_ip']}: "
                f"{anomaly['unique_protocol_count']} unique protocols "
                f"({anomaly['severity']})"
            )
            print("Protocols:", ", ".join(anomaly["protocols"]))
    else:
        print("No protocol diversity anomalies detected.")

    print("\n=== TIME-WINDOW ALERT SPIKE DETECTION ===")

    if time_window_anomalies:
        for anomaly in time_window_anomalies:
            print(
                f"{anomaly['source_ip']}: "
                f"{anomaly['alert_count']} alerts in "
                f"{anomaly['window_seconds']} seconds "
                f"({anomaly['severity']})"
            )
    else:
        print("No time-window alert spikes detected.")

    # Mission 5 terminal output.

    print("\n=== BEHAVIORAL CORRELATION ===")

    if correlated_anomalies:
        for result in correlated_anomalies:
            print(f"\nSource IP: {result['source_ip']}")
            print(f"Anomaly Count: {result['anomaly_count']}")
            print(
                f"Anomaly Types: "
                f"{', '.join(result['anomaly_types'])}"
            )
            print(
                f"Combined Risk Score: {result['risk_score']}/100"
            )
            print(f"Combined Risk Level: {result['risk_level']}")

            print("Correlated Findings:")

            for finding in result["findings"]:
                print(
                    f"- {finding['anomaly_type']} "
                    f"({finding['severity']}, "
                    f"{finding['risk_points']} points)"
                )
    else:
        print("No behavioral anomalies available for correlation.")

    print("\nSecurity report saved:", REPORT_FILE)


if __name__ == "__main__":
    analyze_logs()
