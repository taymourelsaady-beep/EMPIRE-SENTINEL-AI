import ipaddress


# ==========================================
# IP INTELLIGENCE
# ==========================================

def classify_ip(value):
    """Classify an IP address without external lookups."""

    if not value or value == "Unknown":
        return "UNKNOWN"

    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "INVALID IP"

    if address.is_unspecified:
        return "UNSPECIFIED"
    elif address.is_loopback:
        return "LOOPBACK"
    elif address.is_link_local:
        return "LINK-LOCAL"
    elif address.is_multicast:
        return "MULTICAST"
    elif address.is_reserved:
        return "RESERVED"
    elif address.is_private:
        return "PRIVATE"
    elif address.is_global:
        return "PUBLIC"

    return "SPECIAL / UNSPECIFIED"


# ==========================================
# PORT INTELLIGENCE
# ==========================================

def identify_port(port, protocol="Unknown"):
    """Identify common port assignments, not confirmed running services."""

    try:
        port = int(port)
    except (ValueError, TypeError):
        return {
            "service": "UNKNOWN",
            "description": "Port information is unavailable or invalid."
        }

    protocol = str(protocol).upper()

    services = {
        20: ("FTP-DATA", "FTP data transfer service."),
        21: ("FTP", "File Transfer Protocol service."),
        22: ("SSH", "Secure Shell remote administration service."),
        23: ("TELNET", "Telnet remote terminal service."),
        25: ("SMTP", "Email transfer service."),
        53: ("DNS", "Domain Name System name-resolution service."),
        67: ("DHCP", "DHCP server communication port."),
        68: ("DHCP", "DHCP client communication port."),
        80: ("HTTP", "Unencrypted web traffic service."),
        110: ("POP3", "Email retrieval service."),
        123: ("NTP", "Network Time Protocol service."),
        143: ("IMAP", "Email access service."),
        161: ("SNMP", "Network management service."),
        389: ("LDAP", "Directory access service."),
        443: ("HTTPS", "Encrypted web traffic service."),
        445: ("SMB", "Windows file and printer sharing service."),
        465: ("SMTPS", "Email submission over implicit TLS."),
        587: ("SMTP-SUBMISSION", "Email submission service."),
        993: ("IMAPS", "Encrypted IMAP email access."),
        995: ("POP3S", "Encrypted POP3 email retrieval."),
        1433: ("MSSQL", "Microsoft SQL Server database service."),
        3306: ("MYSQL", "MySQL database service."),
        3389: ("RDP", "Remote Desktop Protocol service."),
        5432: ("POSTGRESQL", "PostgreSQL database service."),
        5900: ("VNC", "Virtual Network Computing remote access."),
        8080: ("HTTP-ALT", "Alternative HTTP web service port."),
        8443: ("HTTPS-ALT", "Alternative HTTPS web service port.")
    }

    if port < 0 or port > 65535:
        return {
            "service": "INVALID PORT",
            "description": "Port number is outside the valid range."
        }

    if port in services:
        service, description = services[port]
        return {
            "service": service,
            "description": description
        }

    if port >= 1024:
        return {
            "service": "NON-WELL-KNOWN / UNIDENTIFIED",
            "description": (
                "This port may be an ephemeral client port or an application "
                "port. Its actual service cannot be identified from the port "
                "number alone."
            )
        }

    return {
        "service": "UNASSIGNED / UNKNOWN",
        "description": (
            "No service description is available in the analyst's local database."
        )
    }


# ==========================================
# CONNECTION CONTEXT
# ==========================================

def determine_connection_direction(source_type, destination_type):
    """Estimate direction from IP address classifications."""

    if source_type == "PRIVATE" and destination_type == "PUBLIC":
        return "OUTBOUND"

    if source_type == "PUBLIC" and destination_type == "PRIVATE":
        return "INBOUND"

    if source_type == "PRIVATE" and destination_type == "PRIVATE":
        return "INTERNAL"

    if source_type == "PUBLIC" and destination_type == "PUBLIC":
        return "EXTERNAL"

    return "INDETERMINATE"


def enrich_alert(alert):
    """Add IP, port, and connection context to an alert."""

    source_ip = alert.get("src_ip", "Unknown")
    destination_ip = alert.get("dest_ip", "Unknown")
    source_port = alert.get("src_port", "Unknown")
    destination_port = alert.get("dest_port", "Unknown")
    protocol = alert.get("protocol", "Unknown")

    source_ip_type = classify_ip(source_ip)
    destination_ip_type = classify_ip(destination_ip)

    source_port_info = identify_port(source_port, protocol)
    destination_port_info = identify_port(destination_port, protocol)

    direction = determine_connection_direction(
        source_ip_type,
        destination_ip_type
    )

    return {
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol,
        "source_ip_type": source_ip_type,
        "destination_ip_type": destination_ip_type,
        "source_port_service": source_port_info["service"],
        "source_port_description": source_port_info["description"],
        "destination_service": destination_port_info["service"],
        "destination_port_description": destination_port_info["description"],
        "connection_direction": direction
    }


# ==========================================
# CONTEXTUAL RISK ANALYSIS
# ==========================================

def calculate_contextual_risk(alert, enrichment):
    """
    Calculate an explainable heuristic score.

    This is not a probability of compromise or proof of malicious activity.
    """

    score = 0
    findings = []

    # Suricata severity: 1 is highest priority, 3 is lowest.
    try:
        severity = int(alert.get("severity", 0))
    except (ValueError, TypeError):
        severity = 0

    if severity == 1:
        score += 25
        findings.append("Suricata rule has HIGH priority.")
    elif severity == 2:
        score += 15
        findings.append("Suricata rule has MEDIUM priority.")
    elif severity == 3:
        score += 5
        findings.append("Suricata rule has LOW priority.")

    signature = str(alert.get("signature", "")).lower()

    high_concern_terms = (
        "exploit",
        "malware",
        "trojan",
        "ransomware",
        "command injection",
        "sql injection",
        "brute force",
        "credential theft"
    )

    if any(term in signature for term in high_concern_terms):
        score += 30
        findings.append(
            "Signature contains a keyword associated with a potentially serious threat."
        )

    if "excessive header repetition" in signature:
        score += 20
        findings.append(
            "Signature identifies an HTTP protocol anomaly."
        )

    # Remote administration and file-sharing ports need context.
    remote_access_ports = {22, 23, 445, 3389, 5900}

    try:
        destination_port = int(alert.get("dest_port", -1))
    except (ValueError, TypeError):
        destination_port = -1

    if (
        enrichment["connection_direction"] == "INBOUND"
        and destination_port in remote_access_ports
    ):
        score += 25
        findings.append(
            "Inbound traffic targets a port commonly associated with remote "
            "administration or file sharing. Verify whether this access is authorized."
        )

    if not findings:
        findings.append(
            "No additional contextual risk indicators matched the current rules."
        )

    score = min(score, 100)

    if score >= 60:
        level = "HIGH"
    elif score >= 35:
        level = "MEDIUM"
    elif score >= 15:
        level = "LOW"
    else:
        level = "INFO"

    return {
        "risk_score": score,
        "risk_level": level,
        "risk_findings": findings
    }


# ==========================================
# ALERT ANALYST
# ==========================================

def analyze_alert(alert):
    """Provide explainable rule-based and contextual alert analysis."""

    signature = alert.get("signature", "Unknown")
    category = alert.get("category", "Unknown")
    severity = alert.get("severity", 0)
    protocol = alert.get("protocol", "Unknown")
    destination_port = alert.get("dest_port", "Unknown")

    normalized_signature = str(signature).lower()

    result = {
        "signature": signature,
        "rule_severity": severity,
        "category": category,
        "protocol": protocol,
        "destination_port": destination_port,
        "assessment": "REQUIRES INVESTIGATION",
        "confidence": "LOW",
        "evidence": [],
        "explanation": "",
        "recommendation": ""
    }

    if "apt user-agent" in normalized_signature:
        result["assessment"] = "POSSIBLY EXPECTED ACTIVITY"
        result["confidence"] = "MEDIUM"
        result["evidence"] = [
            "Signature references a Linux APT package manager.",
            "The alert alone does not establish whether traffic was authorized."
        ]
        result["explanation"] = (
            "The signature is associated with Linux package-management traffic."
        )
        result["recommendation"] = (
            "Verify whether an update was expected. Check the destination, "
            "process activity, and package-manager logs."
        )

    elif "kali linux updates" in normalized_signature:
        result["assessment"] = "POSSIBLY EXPECTED ACTIVITY"
        result["confidence"] = "MEDIUM"
        result["evidence"] = [
            "Signature references Kali Linux update activity.",
            "The signature alone cannot confirm whether the traffic is trusted."
        ]
        result["explanation"] = (
            "The alert may be associated with Kali Linux update traffic."
        )
        result["recommendation"] = (
            "Check update history, destination details, and the process "
            "responsible for the connection."
        )

    elif "possible kali linux hostname in dhcp request packet" in normalized_signature:
        result["assessment"] = "POSSIBLY EXPECTED ACTIVITY"
        result["confidence"] = "MEDIUM"
        result["evidence"] = [
            "Signature identifies a possible Kali Linux hostname in a DHCP request.",
            "A hostname alone does not establish malicious activity."
        ]
        result["explanation"] = (
            "The alert identifies a DHCP request containing a hostname "
            "associated with Kali Linux."
        )
        result["recommendation"] = (
            "Verify whether the device is authorized. Check its MAC address, "
            "DHCP lease, and network inventory."
        )

    elif "excessive header repetition" in normalized_signature:
        result["assessment"] = "PROTOCOL ANOMALY"
        result["confidence"] = "HIGH"
        result["evidence"] = [
            "Suricata identified unusual HTTP response header repetition.",
            "Additional traffic inspection is needed to determine its cause."
        ]
        result["explanation"] = (
            "The HTTP response matched a rule for excessive header repetition."
        )
        result["recommendation"] = (
            "Inspect the HTTP transaction, response headers, and related "
            "network activity."
        )

    else:
        result["evidence"] = [
            "No specific analyst rule matched this signature.",
            "The event requires manual investigation."
        ]
        result["explanation"] = (
            "The analyst engine does not currently have a specific rule "
            "for this alert."
        )
        result["recommendation"] = (
            "Review the signature, source and destination, protocol, "
            "and surrounding network events."
        )

    # Combine the existing signature analysis with network context.
    enrichment = enrich_alert(alert)
    contextual_risk = calculate_contextual_risk(alert, enrichment)

    result.update(contextual_risk)

    return result


# ==========================================
# LOCAL TEST
# ==========================================

if __name__ == "__main__":

    test_alert = {
        "signature": "SURICATA HTTP Response excessive header repetition",
        "severity": 3,
        "src_ip": "10.0.2.15",
        "dest_ip": "54.39.128.230",
        "src_port": 40418,
        "dest_port": 80,
        "protocol": "TCP"
    }

    print("=== EMPIRE SENTINEL AI ANALYST ===")
    print(analyze_alert(test_alert))

    print("\n=== NETWORK THREAT CONTEXT ===")
    print(enrich_alert(test_alert))

import ipaddress


# ==========================================
# IP INTELLIGENCE
# ==========================================

def classify_ip(value):
    """Classify an IP address without external lookups."""

    if not value or value == "Unknown":
        return "UNKNOWN"

    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "INVALID IP"

    if address.is_unspecified:
        return "UNSPECIFIED"
    elif address.is_loopback:
        return "LOOPBACK"
    elif address.is_link_local:
        return "LINK-LOCAL"
    elif address.is_multicast:
        return "MULTICAST"
    elif address.is_reserved:
        return "RESERVED"
    elif address.is_private:
        return "PRIVATE"
    elif address.is_global:
        return "PUBLIC"

    return "SPECIAL / UNSPECIFIED"


# ==========================================
# PORT INTELLIGENCE
# ==========================================

def identify_port(port, protocol="Unknown"):
    """Identify common port assignments, not confirmed running services."""

    try:
        port = int(port)
    except (ValueError, TypeError):
        return {
            "service": "UNKNOWN",
            "description": "Port information is unavailable or invalid."
        }

    protocol = str(protocol).upper()

    services = {
        20: ("FTP-DATA", "FTP data transfer service."),
        21: ("FTP", "File Transfer Protocol service."),
        22: ("SSH", "Secure Shell remote administration service."),
        23: ("TELNET", "Telnet remote terminal service."),
        25: ("SMTP", "Email transfer service."),
        53: ("DNS", "Domain Name System name-resolution service."),
        67: ("DHCP", "DHCP server communication port."),
        68: ("DHCP", "DHCP client communication port."),
        80: ("HTTP", "Unencrypted web traffic service."),
        110: ("POP3", "Email retrieval service."),
        123: ("NTP", "Network Time Protocol service."),
        143: ("IMAP", "Email access service."),
        161: ("SNMP", "Network management service."),
        389: ("LDAP", "Directory access service."),
        443: ("HTTPS", "Encrypted web traffic service."),
        445: ("SMB", "Windows file and printer sharing service."),
        465: ("SMTPS", "Email submission over implicit TLS."),
        587: ("SMTP-SUBMISSION", "Email submission service."),
        993: ("IMAPS", "Encrypted IMAP email access."),
        995: ("POP3S", "Encrypted POP3 email retrieval."),
        1433: ("MSSQL", "Microsoft SQL Server database service."),
        3306: ("MYSQL", "MySQL database service."),
        3389: ("RDP", "Remote Desktop Protocol service."),
        5432: ("POSTGRESQL", "PostgreSQL database service."),
        5900: ("VNC", "Virtual Network Computing remote access."),
        8080: ("HTTP-ALT", "Alternative HTTP web service port."),
        8443: ("HTTPS-ALT", "Alternative HTTPS web service port.")
    }

    if port < 0 or port > 65535:
        return {
            "service": "INVALID PORT",
            "description": "Port number is outside the valid range."
        }

    if port in services:
        service, description = services[port]
        return {
            "service": service,
            "description": description
        }

    if port >= 1024:
        return {
            "service": "NON-WELL-KNOWN / UNIDENTIFIED",
            "description": (
                "This port may be an ephemeral client port or an application "
                "port. Its actual service cannot be identified from the port "
                "number alone."
            )
        }

    return {
        "service": "UNASSIGNED / UNKNOWN",
        "description": (
            "No service description is available in the analyst's local database."
        )
    }


# ==========================================
# CONNECTION CONTEXT
# ==========================================

def determine_connection_direction(source_type, destination_type):
    """Estimate direction from IP address classifications."""

    if source_type == "PRIVATE" and destination_type == "PUBLIC":
        return "OUTBOUND"

    if source_type == "PUBLIC" and destination_type == "PRIVATE":
        return "INBOUND"

    if source_type == "PRIVATE" and destination_type == "PRIVATE":
        return "INTERNAL"

    if source_type == "PUBLIC" and destination_type == "PUBLIC":
        return "EXTERNAL"

    return "INDETERMINATE"


def enrich_alert(alert):
    """Add IP, port, and connection context to an alert."""

    source_ip = alert.get("src_ip", "Unknown")
    destination_ip = alert.get("dest_ip", "Unknown")
    source_port = alert.get("src_port", "Unknown")
    destination_port = alert.get("dest_port", "Unknown")
    protocol = alert.get("protocol", "Unknown")

    source_ip_type = classify_ip(source_ip)
    destination_ip_type = classify_ip(destination_ip)

    source_port_info = identify_port(source_port, protocol)
    destination_port_info = identify_port(destination_port, protocol)

    direction = determine_connection_direction(
        source_ip_type,
        destination_ip_type
    )

    return {
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol,
        "source_ip_type": source_ip_type,
        "destination_ip_type": destination_ip_type,
        "source_port_service": source_port_info["service"],
        "source_port_description": source_port_info["description"],
        "destination_service": destination_port_info["service"],
        "destination_port_description": destination_port_info["description"],
        "connection_direction": direction
    }


# ==========================================
# RISK LEVEL CLASSIFICATION
# ==========================================

def classify_risk_level(score):
    """Convert a numeric risk score into a risk level."""

    if score >= 60:
        return "HIGH"
    elif score >= 35:
        return "MEDIUM"
    elif score >= 15:
        return "LOW"

    return "INFO"


# ==========================================
# CONTEXTUAL RISK ANALYSIS
# ==========================================

def calculate_contextual_risk(alert, enrichment):
    """
    Calculate an explainable heuristic score.

    This is not a probability of compromise or proof of malicious activity.
    """

    score = 0
    findings = []

    # Suricata severity: 1 is highest priority, 3 is lowest.
    try:
        severity = int(alert.get("severity", 0))
    except (ValueError, TypeError):
        severity = 0

    if severity == 1:
        score += 25
        findings.append("Suricata rule has HIGH priority.")
    elif severity == 2:
        score += 15
        findings.append("Suricata rule has MEDIUM priority.")
    elif severity == 3:
        score += 5
        findings.append("Suricata rule has LOW priority.")

    signature = str(alert.get("signature", "")).lower()

    high_concern_terms = (
        "exploit",
        "malware",
        "trojan",
        "ransomware",
        "command injection",
        "sql injection",
        "brute force",
        "credential theft"
    )

    if any(term in signature for term in high_concern_terms):
        score += 30
        findings.append(
            "Signature contains a keyword associated with a potentially serious threat."
        )

    if "excessive header repetition" in signature:
        score += 20
        findings.append(
            "Signature identifies an HTTP protocol anomaly."
        )

    # Remote administration and file-sharing ports need context.
    remote_access_ports = {22, 23, 445, 3389, 5900}

    try:
        destination_port = int(alert.get("dest_port", -1))
    except (ValueError, TypeError):
        destination_port = -1

    if (
        enrichment["connection_direction"] == "INBOUND"
        and destination_port in remote_access_ports
    ):
        score += 25
        findings.append(
            "Inbound traffic targets a port commonly associated with remote "
            "administration or file sharing. Verify whether this access is authorized."
        )

    if not findings:
        findings.append(
            "No additional contextual risk indicators matched the current rules."
        )

    score = min(score, 100)

    level = classify_risk_level(score)

    return {
        "risk_score": score,
        "risk_level": level,
        "risk_findings": findings
    }


# ==========================================
# ALERT ANALYST
# ==========================================

def analyze_alert(alert):
    """Provide explainable rule-based and contextual alert analysis."""

    signature = alert.get("signature", "Unknown")
    category = alert.get("category", "Unknown")
    severity = alert.get("severity", 0)
    protocol = alert.get("protocol", "Unknown")
    destination_port = alert.get("dest_port", "Unknown")

    normalized_signature = str(signature).lower()

    result = {
        "signature": signature,
        "rule_severity": severity,
        "category": category,
        "protocol": protocol,
        "destination_port": destination_port,
        "assessment": "REQUIRES INVESTIGATION",
        "confidence": "LOW",
        "evidence": [],
        "explanation": "",
        "recommendation": ""
    }

    if "apt user-agent" in normalized_signature:
        result["assessment"] = "POSSIBLY EXPECTED ACTIVITY"
        result["confidence"] = "MEDIUM"
        result["evidence"] = [
            "Signature references a Linux APT package manager.",
            "The alert alone does not establish whether traffic was authorized."
        ]
        result["explanation"] = (
            "The signature is associated with Linux package-management traffic."
        )
        result["recommendation"] = (
            "Verify whether an update was expected. Check the destination, "
            "process activity, and package-manager logs."
        )

    elif "kali linux updates" in normalized_signature:
        result["assessment"] = "POSSIBLY EXPECTED ACTIVITY"
        result["confidence"] = "MEDIUM"
        result["evidence"] = [
            "Signature references Kali Linux update activity.",
            "The signature alone cannot confirm whether the traffic is trusted."
        ]
        result["explanation"] = (
            "The alert may be associated with Kali Linux update traffic."
        )
        result["recommendation"] = (
            "Check update history, destination details, and the process "
            "responsible for the connection."
        )

    elif "possible kali linux hostname in dhcp request packet" in normalized_signature:
        result["assessment"] = "POSSIBLY EXPECTED ACTIVITY"
        result["confidence"] = "MEDIUM"
        result["evidence"] = [
            "Signature identifies a possible Kali Linux hostname in a DHCP request.",
            "A hostname alone does not establish malicious activity."
        ]
        result["explanation"] = (
            "The alert identifies a DHCP request containing a hostname "
            "associated with Kali Linux."
        )
        result["recommendation"] = (
            "Verify whether the device is authorized. Check its MAC address, "
            "DHCP lease, and network inventory."
        )

    elif "excessive header repetition" in normalized_signature:
        result["assessment"] = "PROTOCOL ANOMALY"
        result["confidence"] = "HIGH"
        result["evidence"] = [
            "Suricata identified unusual HTTP response header repetition.",
            "Additional traffic inspection is needed to determine its cause."
        ]
        result["explanation"] = (
            "The HTTP response matched a rule for excessive header repetition."
        )
        result["recommendation"] = (
            "Inspect the HTTP transaction, response headers, and related "
            "network activity."
        )

    else:
        result["evidence"] = [
            "No specific analyst rule matched this signature.",
            "The event requires manual investigation."
        ]
        result["explanation"] = (
            "The analyst engine does not currently have a specific rule "
            "for this alert."
        )
        result["recommendation"] = (
            "Review the signature, source and destination, protocol, "
            "and surrounding network events."
        )

    # Combine the existing signature analysis with network context.
    enrichment = enrich_alert(alert)
    contextual_risk = calculate_contextual_risk(alert, enrichment)

    result.update(contextual_risk)

    return result


# ==========================================
# LOCAL TEST
# ==========================================

if __name__ == "__main__":

    test_alert = {
        "signature": "SURICATA HTTP Response excessive header repetition",
        "severity": 3,
        "src_ip": "10.0.2.15",
        "dest_ip": "54.39.128.230",
        "src_port": 40418,
        "dest_port": 80,
        "protocol": "TCP"
    }

    print("=== EMPIRE SENTINEL AI ANALYST ===")
    print(analyze_alert(test_alert))

    print("\n=== NETWORK THREAT CONTEXT ===")
    print(enrich_alert(test_alert))
