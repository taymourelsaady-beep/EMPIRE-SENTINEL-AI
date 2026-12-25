# EMPIRE SENTINEL AI

**Defensive Network Security Monitoring and Analysis Prototype**

EMPIRE SENTINEL AI is a Python-based cybersecurity project that analyzes network security events collected by Suricata. It provides a dashboard for monitoring alerts, investigating suspicious activity, and reviewing explainable risk assessments.

## Project Overview

The project reads Suricata EVE JSON logs, processes network events, analyzes security alerts, and presents the results through a Streamlit dashboard.

Its purpose is to demonstrate practical defensive cybersecurity skills, Python development, log analysis, and security monitoring.

## Features

### 1. Network Event Monitoring
- Reads Suricata EVE JSON logs.
- Processes alert and flow events.
- Counts and summarizes network activity.
- Handles missing files, empty logs, and malformed JSON entries.

### 2. Security Alert Analysis
- Analyzes Suricata alerts.
- Identifies known alert categories.
- Provides explanations and supporting evidence.
- Suggests defensive investigation steps.

### 3. IP Intelligence
- Classifies IP addresses as PRIVATE, PUBLIC, LOOPBACK, LINK-LOCAL, MULTICAST, RESERVED, INVALID IP, or UNKNOWN.
- Provides basic IP context without external threat-intelligence lookups.

### 4. Port Intelligence
- Identifies common network services using port numbers.
- Provides descriptions for recognized services.
- Handles invalid and unidentified ports.

### 5. Connection Direction Analysis
- Estimates whether a connection is INBOUND, OUTBOUND, INTERNAL, EXTERNAL, or INDETERMINATE.
- Uses IP classifications to estimate direction, not definitive packet-direction evidence.

### 6. Explainable Risk Assessment
- Calculates a contextual risk score.
- Assigns INFO, LOW, MEDIUM, or HIGH risk levels.
- Displays findings explaining which rules contributed to the score.
- Provides recommendations for further investigation.

**Important:** Risk scores use custom heuristic rules. They are not machine-learning predictions or probabilities that an attack has occurred.

### 7. Streamlit Dashboard

The dashboard displays:
- Total network events.
- Total security alerts.
- Total flow events.
- Suricata alert severity.
- AI risk-level distribution.
- Top source and destination IP addresses.
- Alert investigation details.
- IP and port intelligence.
- Risk scores, findings, and recommendations.

## Technology Stack

- Python
- Suricata
- JSON / EVE JSON
- Streamlit
- IP address analysis
- Python unittest

## Project Structure

```text
EMPIRE-SENTINEL-AI/
├── src/
│   ├── ai_analyst.py
│   ├── dashboard.py
│   ├── log_analyzer.py
│   └── main.py
├── tests/
│   ├── test_ai_analyst.py
│   └── test_log_analyzer.py
├── data/
├── reports/
├── .gitignore
└── README.md
```

## Installation

Clone the repository:

```bash
git clone https://github.com/taymourelsaady-beep/EMPIRE-SENTINEL-AI.git
cd EMPIRE-SENTINEL-AI
```

Create a virtual environment:

```bash
python3 -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

Install Streamlit:

```bash
pip install streamlit
```

## Running the Dashboard

From the project directory:

```bash
sudo .venv/bin/streamlit run src/dashboard.py --server.address 127.0.0.1
```

Open:

```text
http://localhost:8501
```

The dashboard expects Suricata EVE JSON logs at:

```text
/var/log/suricata/eve.json
```

## Running the Log Analyzer

```bash
sudo .venv/bin/python src/log_analyzer.py
```

## Running Tests

Run the complete test suite:

```bash
python3 -m unittest discover -s tests -v
```

Compile-check the project:

```bash
python3 -m compileall -q src tests
```

## Current Limitations

- Risk assessment uses custom rule-based logic.
- No trained machine-learning model is currently implemented.
- IP classification does not establish whether an address is malicious.
- Port identification does not confirm that a service is running.
- Connection direction is estimated from IP classifications.
- External threat-intelligence integration is not currently implemented.

## Development Roadmap

Future development may include:
- External threat-intelligence integration.
- Improved alert correlation.
- Historical security-event analysis.
- Advanced anomaly detection.
- Machine-learning-assisted security analysis.
- Automated defensive reporting.
- Improved dashboard investigation workflows.

## Project Status

**Active Development**

EMPIRE SENTINEL AI is an evolving defensive cybersecurity prototype. Its current focus is reliable log processing, explainable alert analysis, contextual risk assessment, testing, and dashboard functionality.

---

**Developed as part of the AI EMPIRE initiative.**
