# EMPIRE SENTINEL AI

**A Defensive Network Security Monitoring and Analysis Prototype**

## Overview

EMPIRE SENTINEL AI is a Python-based cybersecurity project that analyzes network events collected by Suricata and displays security monitoring information through a Streamlit dashboard.

## Features

- Suricata EVE JSON log analysis
- Network event, alert, and flow counting
- Suricata rule severity classification
- Top source and destination IP analysis
- Automated text security reports
- Interactive Streamlit dashboard

## Technology Stack

- Python
- Suricata
- Streamlit
- Linux
- JSON

## Installation

Clone the repository:

    git clone https://github.com/taymourelsaady-beep/EMPIRE-SENTINEL-AI.git
    cd EMPIRE-SENTINEL-AI

Create a virtual environment:

    python3 -m venv .venv
    source .venv/bin/activate
    pip install streamlit

Ensure Suricata is installed, running, and generating:

    /var/log/suricata/eve.json

## Running the Project

Run the log analyzer:

    sudo .venv/bin/python src/log_analyzer.py

Launch the dashboard locally:

    sudo .venv/bin/streamlit run src/dashboard.py --server.address 127.0.0.1

Open http://localhost:8501 in your browser.

## Security Notice

This project is intended for defensive monitoring in authorized environments.

Suricata rule severity does not confirm malicious activity. Alerts require investigation.

Do not publish raw security logs, reports, packet captures, or sensitive network information.

## Project Status

Development / Portfolio Prototype.

Future development may include automated alert analysis, anomaly detection, threat intelligence enrichment, and response recommendations.

---

Created as part of the AI EMPIRE cybersecurity development journey.
