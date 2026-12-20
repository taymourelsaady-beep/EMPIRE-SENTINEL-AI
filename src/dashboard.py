
import json
import streamlit as st
from collections import Counter
from pathlib import Path

LOG_FILE = Path("/var/log/suricata/eve.json")

st.set_page_config(
    page_title="EMPIRE SENTINEL AI",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ EMPIRE SENTINEL AI")
st.caption("Network Security Monitoring Dashboard")
st.info("Note: Alert severity reflects Suricata rule classification. Alerts are indicators for investigation, not confirmation of malicious activity.")

@st.cache_data(ttl=10)
def load_data():
    events = 0
    alerts = []
    flows = 0
    severity_counts = Counter()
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
                    alert = event.get("alert", {})
                    severity = alert.get("severity", 0)

                    if severity == 1:
                        risk = "HIGH"
                    elif severity == 2:
                        risk = "MEDIUM"
                    elif severity == 3:
                        risk = "LOW"
                    else:
                        risk = "UNKNOWN"

                    src = event.get("src_ip", "Unknown")
                    dst = event.get("dest_ip", "Unknown")

                    alerts.append({
                        "Signature": alert.get("signature", "Unknown"),
                        "Rule Severity": risk,
                        "Source IP": src,
                        "Destination IP": dst,
                        "Category": alert.get("category", "Unknown")
                    })

                    severity_counts[risk] += 1
                    sources[src] += 1
                    destinations[dst] += 1

        return events, alerts, flows, severity_counts, sources, destinations

    except PermissionError:
        st.error("Permission denied. Start the dashboard with sudo.")
        st.stop()

    except FileNotFoundError:
        st.error("Suricata log file was not found.")
        st.stop()


events, alerts, flows, severity, sources, destinations = load_data()

st.subheader("Network Overview")

c1, c2, c3 = st.columns(3)
c1.metric("Total Events", events)
c2.metric("Security Alerts", len(alerts))
c3.metric("Flow Events", flows)

st.divider()

st.subheader("Alert Severity")

a, b, c, d = st.columns(4)
a.metric("HIGH", severity["HIGH"])
b.metric("MEDIUM", severity["MEDIUM"])
c.metric("LOW", severity["LOW"])
d.metric("UNKNOWN", severity["UNKNOWN"])

st.bar_chart({
    "Alerts": {
        "HIGH": severity["HIGH"],
        "MEDIUM": severity["MEDIUM"],
        "LOW": severity["LOW"],
        "UNKNOWN": severity["UNKNOWN"]
    }
})

st.divider()

left, right = st.columns(2)

with left:
    st.subheader("Top Source IPs")
    st.dataframe(
        [{"IP": ip, "Alerts": count}
         for ip, count in sources.most_common(5)],
        width="stretch"
    )

with right:
    st.subheader("Top Destination IPs")
    st.dataframe(
        [{"IP": ip, "Alerts": count}
         for ip, count in destinations.most_common(5)],
        width="stretch"
    )

st.divider()

st.subheader("Security Alert Details")
st.dataframe(alerts, width="stretch")

if st.button("Refresh Data"):
    st.cache_data.clear()
    st.rerun()

st.caption("EMPIRE SENTINEL AI | Defensive Monitoring | Suricata")
