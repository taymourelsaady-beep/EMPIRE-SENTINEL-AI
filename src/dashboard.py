import json
import streamlit as st

from pathlib import Path
from collections import Counter

from ai_analyst import analyze_alert, enrich_alert


# ==========================================
# DASHBOARD CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="EMPIRE SENTINEL AI",
    page_icon="🛡️",
    layout="wide"
)

LOG_FILE = Path("/var/log/suricata/eve.json")


# ==========================================
# SURICATA LOG ANALYZER
# ==========================================

@st.cache_data(ttl=10)
def load_data():

    events = 0
    alerts = []
    flows = 0

    severity_counts = Counter()
    assessment_counts = Counter()
    risk_counts = Counter()
    sources = Counter()
    destinations = Counter()

    try:

        with LOG_FILE.open() as file:

            for line in file:

                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue

                events += 1

                event_type = event.get("event_type")

                if event_type == "flow":
                    flows += 1

                elif event_type == "alert":

                    alert_data = event.get("alert", {})

                    severity = alert_data.get("severity", 0)

                    if severity == 1:
                        rule_risk = "HIGH"
                    elif severity == 2:
                        rule_risk = "MEDIUM"
                    elif severity == 3:
                        rule_risk = "LOW"
                    else:
                        rule_risk = "UNKNOWN"

                    src = event.get("src_ip", "Unknown")
                    dst = event.get("dest_ip", "Unknown")
                    protocol = event.get("proto", "Unknown")
                    dest_port = event.get("dest_port", "Unknown")

                    analyst_input = {
                        "signature": alert_data.get("signature", "Unknown"),
                        "category": alert_data.get("category", "Unknown"),
                        "severity": severity,
                        "src_ip": src,
                        "dest_ip": dst,
                        "src_port": event.get("src_port", "Unknown"),
                        "dest_port": dest_port,
                        "protocol": protocol
                    }

                    analysis = analyze_alert(analyst_input)
                    enrichment = enrich_alert(analyst_input)

                    alerts.append({
                        "Signature": analysis["signature"],
                        "Rule Severity": rule_risk,
                        "AI Risk Score": analysis["risk_score"],
                        "AI Risk Level": analysis["risk_level"],
                        "Assessment": analysis["assessment"],
                        "Rule-Match Confidence": analysis["confidence"],
                        "Source IP": src,
                        "Source IP Type": enrichment["source_ip_type"],
                        "Destination IP": dst,
                        "Destination IP Type": enrichment["destination_ip_type"],
                        "Source Port": enrichment["source_port"],
                        "Destination Port": dest_port,
                        "Source Port Service": enrichment["source_port_service"],
                        "Destination Service": enrichment["destination_service"],
                        "Source Port Description": enrichment["source_port_description"],
                        "Destination Port Description": enrichment["destination_port_description"],
                        "Connection Direction": enrichment["connection_direction"],
                        "Protocol": protocol,
                        "Category": analysis["category"],
                        "Evidence": " | ".join(analysis["evidence"]),
                        "Explanation": analysis["explanation"],
                        "Recommendation": analysis["recommendation"],
                        "Risk Findings": analysis["risk_findings"]
                    })

                    severity_counts[rule_risk] += 1
                    assessment_counts[analysis["assessment"]] += 1
                    risk_counts[analysis["risk_level"]] += 1

                    sources[src] += 1
                    destinations[dst] += 1

        return (
            events,
            alerts,
            flows,
            severity_counts,
            assessment_counts,
            risk_counts,
            sources,
            destinations
        )

    except PermissionError:
        st.error("Permission denied. Start the dashboard with sudo.")
        st.stop()

    except FileNotFoundError:
        st.error("Suricata log file was not found.")
        st.stop()


# ==========================================
# DASHBOARD HEADER
# ==========================================

st.title("🛡️ EMPIRE SENTINEL AI")

st.caption("Intelligent Network Security Monitoring Dashboard")

st.info(
    "Suricata alerts are indicators for investigation, not confirmation "
    "of malicious activity. Rule-match confidence is not attack probability. "
    "AI Risk Score is a preliminary rule-based heuristic, not a probability "
    "of compromise."
)


# ==========================================
# LOAD DATA
# ==========================================

(
    events,
    alerts,
    flows,
    severity,
    assessments,
    risk_levels,
    sources,
    destinations
) = load_data()


# ==========================================
# NETWORK OVERVIEW
# ==========================================

st.subheader("Network Overview")

c1, c2, c3 = st.columns(3)

c1.metric("Total Events", events)
c2.metric("Security Alerts", len(alerts))
c3.metric("Flow Events", flows)

st.divider()


# ==========================================
# SURICATA ALERT SEVERITY
# ==========================================

st.subheader("Suricata Alert Severity")

a, b, c, d = st.columns(4)

a.metric("HIGH", severity["HIGH"])
b.metric("MEDIUM", severity["MEDIUM"])
c.metric("LOW", severity["LOW"])
d.metric("UNKNOWN", severity["UNKNOWN"])

severity_chart = {
    "Alerts": {
        "HIGH": severity["HIGH"],
        "MEDIUM": severity["MEDIUM"],
        "LOW": severity["LOW"],
        "UNKNOWN": severity["UNKNOWN"]
    }
}

st.bar_chart(severity_chart)

st.divider()


# ==========================================
# AI RISK ANALYSIS
# ==========================================

st.subheader("EMPIRE AI Risk Analysis")

st.caption(
    "Heuristic risk levels calculated from alert severity, "
    "signature keywords, and selected network context."
)

r1, r2, r3, r4 = st.columns(4)

r1.metric("HIGH RISK", risk_levels["HIGH"])
r2.metric("MEDIUM RISK", risk_levels["MEDIUM"])
r3.metric("LOW RISK", risk_levels["LOW"])
r4.metric("INFO", risk_levels["INFO"])

risk_chart = {
    "Alerts": {
        "HIGH": risk_levels["HIGH"],
        "MEDIUM": risk_levels["MEDIUM"],
        "LOW": risk_levels["LOW"],
        "INFO": risk_levels["INFO"]
    }
}

st.bar_chart(risk_chart)

st.divider()


# ==========================================
# ANALYST ASSESSMENTS
# ==========================================

st.subheader("Analyst Assessments")

if assessments:

    st.bar_chart(dict(assessments))

    for assessment, count in assessments.items():
        st.write(f"**{assessment}:** {count}")

else:
    st.info("No analyst assessments available.")

st.divider()


# ==========================================
# IP ANALYSIS
# ==========================================

left, right = st.columns(2)

with left:

    st.subheader("Top Source IPs")

    st.dataframe(
        [
            {"IP": ip, "Alerts": count}
            for ip, count in sources.most_common(5)
        ],
        width="stretch"
    )

with right:

    st.subheader("Top Destination IPs")

    st.dataframe(
        [
            {"IP": ip, "Alerts": count}
            for ip, count in destinations.most_common(5)
        ],
        width="stretch"
    )

st.divider()


# ==========================================
# SECURITY ALERT DETAILS
# ==========================================

st.subheader("Security Alert Details")

if alerts:

    st.dataframe(
        alerts,
        width="stretch",
        hide_index=True
    )

else:
    st.success("No Suricata alerts found in the current log.")

st.divider()


# ==========================================
# DETAILED ALERT INVESTIGATION
# ==========================================

st.subheader("Detailed Alert Investigation")

if alerts:

    selected_alert = st.selectbox(
        "Select an alert to investigate",
        range(len(alerts)),
        format_func=lambda i: (
            f"Alert #{i + 1}: {alerts[i]['Signature']}"
        ),
        key="empire_alert_selector"
    )

    selected = alerts[selected_alert]

    # AI RISK RESULT
    st.write("### EMPIRE AI Risk Assessment")

    risk_col1, risk_col2 = st.columns(2)

    risk_col1.metric(
        "AI Risk Score",
        f"{selected['AI Risk Score']} / 100"
    )

    risk_col2.metric(
        "AI Risk Level",
        selected["AI Risk Level"]
    )

    st.write("**Risk Findings:**")

    for finding in selected["Risk Findings"]:
        st.write(f"- {finding}")

    st.caption(
        "This score is generated by predefined analysis rules. "
        "It is not a machine-learning prediction or a probability of attack."
    )

    st.divider()

    # IP INTELLIGENCE
    st.write("### IP Intelligence")

    ip_col1, ip_col2 = st.columns(2)

    with ip_col1:
        st.write("**Source IP**")
        st.code(selected["Source IP"])
        st.write(f"Address Type: {selected['Source IP Type']}")

    with ip_col2:
        st.write("**Destination IP**")
        st.code(selected["Destination IP"])
        st.write(f"Address Type: {selected['Destination IP Type']}")

    st.write("**Protocol:**", selected["Protocol"])
    st.write("**Source Port:**", selected["Source Port"])
    st.write("**Destination Port:**", selected["Destination Port"])

    # NETWORK CONTEXT
    st.write("### Network Threat Context")

    st.write(
        "**Observed Packet Direction (Estimated):**",
        selected["Connection Direction"]
    )

    st.caption(
        "Inferred from source and destination IP address types. "
        "This does not establish which endpoint initiated the connection."
    )

    context_col1, context_col2 = st.columns(2)

    with context_col1:
        st.write("**Source Port Service:**", selected["Source Port Service"])
        st.caption(selected["Source Port Description"])

    with context_col2:
        st.write("**Destination Service:**", selected["Destination Service"])
        st.caption(selected["Destination Port Description"])

    st.divider()

    # ANALYST ASSESSMENT
    st.write("### Analyst Assessment")
    st.write(selected["Assessment"])

    st.write("### Rule-Match Confidence")
    st.write(selected["Rule-Match Confidence"])

    st.write("### Evidence")
    st.write(selected["Evidence"])

    st.write("### Explanation")
    st.write(selected["Explanation"])

    st.write("### Recommended Action")
    st.write(selected["Recommendation"])

else:
    st.info("There are no alerts to investigate.")

st.divider()


# ==========================================
# REFRESH DATA
# ==========================================

if st.button("Refresh Data", key="empire_refresh_button"):

    st.cache_data.clear()
    st.rerun()


# ==========================================
# FOOTER
# ==========================================

st.caption(
    "EMPIRE SENTINEL AI | Defensive Monitoring | Suricata | Contextual Risk Engine"
)
