# CodeAlpha_NetworkSniffer

## Smart Network Packet Analyzer

A live network packet capture and analysis dashboard built with Python, Scapy, and Streamlit — developed as part of the CodeAlpha Cyber Security Internship (Task 1: Basic Network Sniffer).

## What it does

This tool captures live network traffic on your machine and displays it in a real-time, interactive dashboard. It goes beyond a basic sniffer by adding live visualizations, filtering, search, and lightweight threat detection.

### Core features (Task 1 requirements)
- Captures live network packets using Scapy
- Displays source IP, destination IP, protocol, packet size, and port numbers
- Shows how data flows through the network in real time

### Additional features
- Live packet counter and per-protocol metrics
- Protocol distribution pie chart and top-talkers bar chart
- Filter by TCP / UDP / ICMP / OTHER
- Search by source or destination IP
- Export captured data to CSV, or download a text summary report
- Heuristic suspicious-port detection (flags traffic on ports historically linked to malware, backdoors, or risky exposed services such as Telnet, exposed RDP, or common botnet C2 channels)
- Dark-themed UI

## Tech stack

- Python 3 - core language
- Scapy - packet capture and parsing
- Streamlit - interactive web dashboard
- Pandas - data handling and filtering
- Plotly - live charts

## How it works

sniffer.py runs Scapy's packet sniffer in a background thread, classifying each packet by protocol (TCP/UDP/ICMP) and checking source/destination ports against a small watch-list of suspicious ports. Parsed packets are pushed into a thread-safe queue.

app.py is the Streamlit front end. It drains that queue on every refresh, stores packets in session state, and renders the live metrics, charts, and filterable log table.

## Running it locally

Requirements: Python 3.9+, and administrator/root privileges (raw packet capture is gated by the OS on every platform). On Windows, Npcap must be installed first.

pip install -r requirements.txt

Windows (as Administrator): python -m streamlit run app.py

Linux/macOS: sudo streamlit run app.py

Then open http://localhost:8501 in your browser.

## Notes on the suspicious-port watch-list

The suspicious-port list in sniffer.py is a heuristic aid, not a definitive verdict — a flagged packet means "worth a closer look," not "confirmed threat." It's meant to build intuition about which ports are commonly abused, a core learning goal of this task.

---
Built as part of the CodeAlpha Cyber Security Internship.