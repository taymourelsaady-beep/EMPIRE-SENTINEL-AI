
from collections import Counter, defaultdict
from datetime import datetime, timezone
import ipaddress


def is_valid_source_ip(value):
    """Check whether a source IP is valid and usable for host analysis."""

    if not isinstance(value, str):
        return False

    try:
        ip = ipaddress.ip_address(value)
        return not ip.is_unspecified
    except ValueError:
        return False


def validate_threshold(threshold):
    """Validate a detection threshold."""

    if isinstance(threshold, bool) or not isinstance(threshold, int):
        raise ValueError("Threshold must be a positive integer.")

    if threshold < 1:
        raise ValueError("Threshold must be a positive integer.")


def validate_events(events):
    """Validate the event collection."""

    if not isinstance(events, list):
        raise TypeError("Events must be provided as a list.")


def detect_source_ip_spikes(events, threshold=5):
    """Detect source IP addresses generating unusually many alerts."""

    validate_threshold(threshold)
    validate_events(events)

    source_counts = Counter()

    for event in events:
        if not isinstance(event, dict):
            continue

        if event.get("event_type") != "alert":
            continue

        source_ip = event.get("src_ip")

        if not is_valid_source_ip(source_ip):
            continue

        source_counts[source_ip] += 1

    anomalies = []

    for source_ip, alert_count in source_counts.most_common():
        if alert_count >= threshold:
            anomalies.append({
                "source_ip": source_ip,
                "alert_count": alert_count,
                "severity": (
                    "HIGH"
                    if alert_count >= threshold * 2
                    else "MEDIUM"
                ),
                "anomaly_type": "SOURCE_IP_ALERT_SPIKE",
                "explanation": (
                    f"Source IP {source_ip} generated "
                    f"{alert_count} alerts. "
                    f"The configured threshold is {threshold}."
                )
            })

    return anomalies


def detect_destination_port_diversity(events, threshold=5):
    """Detect source IPs generating alerts across many unique destination ports."""

    validate_threshold(threshold)
    validate_events(events)

    source_ports = defaultdict(set)

    for event in events:
        if not isinstance(event, dict):
            continue

        if event.get("event_type") != "alert":
            continue

        source_ip = event.get("src_ip")
        destination_port = event.get("dest_port")

        if not is_valid_source_ip(source_ip):
            continue

        if (
            not isinstance(destination_port, int)
            or isinstance(destination_port, bool)
            or not 1 <= destination_port <= 65535
        ):
            continue

        source_ports[source_ip].add(destination_port)

    anomalies = []

    for source_ip, ports in source_ports.items():
        unique_port_count = len(ports)

        if unique_port_count >= threshold:
            anomalies.append({
                "source_ip": source_ip,
                "unique_port_count": unique_port_count,
                "destination_ports": sorted(ports),
                "severity": (
                    "HIGH"
                    if unique_port_count >= threshold * 2
                    else "MEDIUM"
                ),
                "anomaly_type": "DESTINATION_PORT_DIVERSITY",
                "explanation": (
                    f"Source IP {source_ip} generated alerts "
                    f"across {unique_port_count} unique destination ports. "
                    f"The configured threshold is {threshold}."
                )
            })

    return sorted(
        anomalies,
        key=lambda item: item["unique_port_count"],
        reverse=True
    )


def detect_protocol_diversity(events, threshold=3):
    """Detect source IPs generating alerts across multiple unique protocols."""

    validate_threshold(threshold)
    validate_events(events)

    valid_protocols = {"TCP", "UDP", "ICMP", "ICMPV6"}
    source_protocols = defaultdict(set)

    for event in events:
        if not isinstance(event, dict):
            continue

        if event.get("event_type") != "alert":
            continue

        source_ip = event.get("src_ip")
        protocol = event.get("proto")

        if not is_valid_source_ip(source_ip):
            continue

        if not isinstance(protocol, str):
            continue

        protocol = protocol.strip().upper()

        if protocol not in valid_protocols:
            continue

        source_protocols[source_ip].add(protocol)

    anomalies = []

    for source_ip, protocols in source_protocols.items():
        unique_protocol_count = len(protocols)

        if unique_protocol_count >= threshold:
            anomalies.append({
                "source_ip": source_ip,
                "unique_protocol_count": unique_protocol_count,
                "protocols": sorted(protocols),
                "severity": (
                    "HIGH"
                    if unique_protocol_count >= threshold + 1
                    else "MEDIUM"
                ),
                "anomaly_type": "PROTOCOL_DIVERSITY",
                "explanation": (
                    f"Source IP {source_ip} generated alerts "
                    f"across {unique_protocol_count} unique "
                    f"network protocols. "
                    f"The configured threshold is {threshold}."
                )
            })

    return sorted(
        anomalies,
        key=lambda item: item["unique_protocol_count"],
        reverse=True
    )


def parse_event_timestamp(value):
    """Parse an ISO-8601 timestamp and normalize it to UTC."""

    if not isinstance(value, str) or not value.strip():
        return None

    try:
        timestamp = datetime.fromisoformat(
            value.strip().replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        return timestamp.astimezone(timezone.utc)

    except (ValueError, TypeError, OverflowError):
        return None


def detect_time_window_alert_spikes(
    events,
    threshold=10,
    window_seconds=60
):
    """Detect unusually high alert volumes within a time window."""

    validate_threshold(threshold)
    validate_events(events)

    if (
        not isinstance(window_seconds, int)
        or isinstance(window_seconds, bool)
        or window_seconds < 1
    ):
        raise ValueError("Window must be a positive integer.")

    source_timestamps = defaultdict(list)

    for event in events:
        if not isinstance(event, dict):
            continue

        if event.get("event_type") != "alert":
            continue

        source_ip = event.get("src_ip")

        if not is_valid_source_ip(source_ip):
            continue

        timestamp = parse_event_timestamp(event.get("timestamp"))

        if timestamp is None:
            continue

        source_timestamps[source_ip].append(timestamp)

    anomalies = []

    for source_ip, timestamps in source_timestamps.items():
        timestamps.sort()

        left = 0
        best_count = 0
        best_start = None
        best_end = None

        for right in range(len(timestamps)):
            while (
                timestamps[right] - timestamps[left]
            ).total_seconds() > window_seconds:
                left += 1

            current_count = right - left + 1

            if current_count > best_count:
                best_count = current_count
                best_start = timestamps[left]
                best_end = timestamps[right]

        if best_count >= threshold:
            anomalies.append({
                "source_ip": source_ip,
                "alert_count": best_count,
                "window_seconds": window_seconds,
                "window_start": best_start.isoformat(),
                "window_end": best_end.isoformat(),
                "severity": (
                    "HIGH"
                    if best_count >= threshold * 2
                    else "MEDIUM"
                ),
                "anomaly_type": "TIME_WINDOW_SPIKE",
                "explanation": (
                    f"Source IP {source_ip} generated "
                    f"{best_count} alerts within "
                    f"{window_seconds} seconds. "
                    f"The configured threshold is {threshold}."
                )
            })

    return sorted(
        anomalies,
        key=lambda item: item["alert_count"],
        reverse=True
    )


def correlate_behavior_anomalies(findings):
    """
    Group behavioral anomalies by source IP and calculate
    a combined rule-based risk score.
    """

    if not isinstance(findings, list):
        raise TypeError("Findings must be provided as a list.")

    severity_points = {
        "LOW": 10,
        "MEDIUM": 20,
        "HIGH": 35,
        "UNKNOWN": 0,
    }

    correlated = defaultdict(list)

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        source_ip = finding.get("source_ip")
        severity = finding.get("severity")
        anomaly_type = finding.get("anomaly_type")

        if not is_valid_source_ip(source_ip):
            continue

        if not isinstance(anomaly_type, str) or not anomaly_type.strip():
            continue

        if not isinstance(severity, str):
            severity = "UNKNOWN"
        else:
            severity = severity.upper()

        if severity not in severity_points:
            severity = "UNKNOWN"

        correlated[source_ip].append({
            "anomaly_type": anomaly_type,
            "severity": severity,
            "risk_points": severity_points[severity],
        })

    results = []

    for source_ip, anomalies in correlated.items():
        risk_score = min(
            sum(item["risk_points"] for item in anomalies),
            100,
        )

        if risk_score >= 60:
            risk_level = "HIGH"
        elif risk_score >= 30:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        anomaly_types = sorted({
            item["anomaly_type"] for item in anomalies
        })

        results.append({
            "source_ip": source_ip,
            "anomaly_count": len(anomalies),
            "anomaly_types": anomaly_types,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "findings": anomalies,
        })

    return sorted(
        results,
        key=lambda item: item["risk_score"],
        reverse=True,
    )
