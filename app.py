"""
Smart Network Packet Analyzer
A live packet-capture dashboard built with Streamlit + Scapy.

Run with (requires elevated privileges to capture packets):
    sudo streamlit run app.py        (macOS/Linux)
    streamlit run app.py             (Windows, run terminal as Administrator, Npcap installed)
"""

import io
import queue
import time
from collections import Counter

import pandas as pd
import plotly.express as px
import streamlit as st

from sniffer import PacketSniffer, SUSPICIOUS_PORTS, SCAPY_AVAILABLE

# --------------------------------------------------------------------------------------
# Page config & style
# --------------------------------------------------------------------------------------
st.set_page_config(
    page_title="Smart Network Packet Analyzer",
    page_icon="N",
    layout="wide",
    initial_sidebar_state="expanded",
)

CUSTOM_CSS = """
<style>
    .stApp { background-color: #0e1117; }
    .metric-card {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 10px;
        padding: 14px 18px;
        text-align: center;
    }
    .suspicious-row { background-color: #3b0f0f !important; }
    div[data-testid="stMetricValue"] { color: #58a6ff; }
    footer {visibility: hidden;}
    #MainMenu {visibility: hidden;}
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

# --------------------------------------------------------------------------------------
# Session state init
# --------------------------------------------------------------------------------------
if "packets" not in st.session_state:
    st.session_state.packets = []          # list of dicts
if "packet_queue" not in st.session_state:
    st.session_state.packet_queue = queue.Queue()
if "sniffer" not in st.session_state:
    st.session_state.sniffer = None
if "capturing" not in st.session_state:
    st.session_state.capturing = False
if "last_error" not in st.session_state:
    st.session_state.last_error = None

# --------------------------------------------------------------------------------------
# Sidebar controls
# --------------------------------------------------------------------------------------
st.sidebar.title("Capture Controls")

if not SCAPY_AVAILABLE:
    st.sidebar.error("Scapy not installed. Run: pip install scapy")

interfaces = ["Any / Default"] + PacketSniffer.list_interfaces()
selected_iface = st.sidebar.selectbox("Network Interface", interfaces)

protocol_filter_options = ["TCP", "UDP", "ICMP", "OTHER"]
proto_choice = st.sidebar.multiselect(
    "Protocol filter (capture)", protocol_filter_options, default=protocol_filter_options
)

bpf_map = {"TCP": "tcp", "UDP": "udp", "ICMP": "icmp"}
active_bpf = [bpf_map[p] for p in proto_choice if p in bpf_map]
bpf_filter = " or ".join(active_bpf) if active_bpf and len(active_bpf) < 3 else None

search_ip = st.sidebar.text_input("Search IP (source or destination)", "")

max_rows = st.sidebar.slider("Max packets kept in view", 100, 5000, 1000, step=100)

auto_refresh = st.sidebar.checkbox("Auto-refresh (live mode)", value=True)
refresh_rate = st.sidebar.slider("Refresh interval (seconds)", 1, 5, 2)

col_a, col_b = st.sidebar.columns(2)
start_clicked = col_a.button("Start", use_container_width=True, disabled=st.session_state.capturing)
stop_clicked = col_b.button("Stop", use_container_width=True, disabled=not st.session_state.capturing)

if st.sidebar.button("Clear Log", use_container_width=True):
    st.session_state.packets = []

st.sidebar.markdown("---")
st.sidebar.caption(
    "Live capture requires administrator/root privileges "
    "(sudo on Linux/macOS, or Npcap + Admin terminal on Windows)."
)

# --------------------------------------------------------------------------------------
# Start / stop capture
# --------------------------------------------------------------------------------------
if start_clicked and not st.session_state.capturing:
    sniffer = PacketSniffer(
        packet_queue=st.session_state.packet_queue,
        iface=selected_iface,
        bpf_filter=bpf_filter,
    )
    sniffer.start()
    st.session_state.sniffer = sniffer
    st.session_state.capturing = True
    st.session_state.last_error = None

if stop_clicked and st.session_state.capturing:
    if st.session_state.sniffer:
        st.session_state.sniffer.stop()
    st.session_state.capturing = False

# --------------------------------------------------------------------------------------
# Drain queue into session state
# --------------------------------------------------------------------------------------
drained = 0
while True:
    try:
        item = st.session_state.packet_queue.get_nowait()
    except queue.Empty:
        break
    if "error" in item:
        st.session_state.last_error = item["error"]
        st.session_state.capturing = False
        continue
    st.session_state.packets.append(item)
    drained += 1

if len(st.session_state.packets) > max_rows:
    st.session_state.packets = st.session_state.packets[-max_rows:]

if st.session_state.last_error:
    st.error(f"Capture error: {st.session_state.last_error}")

# --------------------------------------------------------------------------------------
# Header
# --------------------------------------------------------------------------------------
status_text = "LIVE" if st.session_state.capturing else "STOPPED"
st.title("Smart Network Packet Analyzer")
st.markdown(f"**Status:** {status_text}  |  **Interface:** `{selected_iface}`")

# --------------------------------------------------------------------------------------
# Build dataframe (with UI-level filters: protocol + search)
# --------------------------------------------------------------------------------------
df = pd.DataFrame(st.session_state.packets)

if not df.empty:
    if proto_choice:
        df_view = df[df["protocol"].isin(proto_choice)]
    else:
        df_view = df.copy()

    if search_ip.strip():
        term = search_ip.strip()
        df_view = df_view[
            df_view["src_ip"].str.contains(term, na=False)
            | df_view["dst_ip"].str.contains(term, na=False)
        ]
else:
    df_view = df.copy()

# --------------------------------------------------------------------------------------
# Live metrics row
# --------------------------------------------------------------------------------------
total = len(df)
tcp_count = int((df["protocol"] == "TCP").sum()) if not df.empty else 0
udp_count = int((df["protocol"] == "UDP").sum()) if not df.empty else 0
icmp_count = int((df["protocol"] == "ICMP").sum()) if not df.empty else 0
suspicious_count = int(df["suspicious"].sum()) if not df.empty and "suspicious" in df else 0

m1, m2, m3, m4, m5 = st.columns(5)
m1.metric("Total Packets", total)
m2.metric("TCP", tcp_count)
m3.metric("UDP", udp_count)
m4.metric("ICMP", icmp_count)
m5.metric("Suspicious", suspicious_count)

st.markdown("---")

# --------------------------------------------------------------------------------------
# Charts row
# --------------------------------------------------------------------------------------
c1, c2 = st.columns([1, 1])

with c1:
    st.subheader("Protocol Distribution")
    if not df.empty:
        proto_counts = df["protocol"].value_counts().reset_index()
        proto_counts.columns = ["Protocol", "Count"]
        fig = px.pie(
            proto_counts,
            names="Protocol",
            values="Count",
            hole=0.45,
            color_discrete_sequence=px.colors.qualitative.Set2,
        )
        fig.update_layout(
            paper_bgcolor="#0e1117",
            plot_bgcolor="#0e1117",
            font_color="white",
            legend=dict(orientation="h"),
            margin=dict(t=10, b=10, l=10, r=10),
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No packets captured yet.")

with c2:
    st.subheader("Top Talkers (Source IPs)")
    if not df.empty:
        top_ips = df["src_ip"].value_counts().head(8).reset_index()
        top_ips.columns = ["Source IP", "Count"]
        fig2 = px.bar(
            top_ips, x="Count", y="Source IP", orientation="h",
            color="Count", color_continuous_scale="Blues"
        )
        fig2.update_layout(
            paper_bgcolor="#0e1117",
            plot_bgcolor="#0e1117",
            font_color="white",
            margin=dict(t=10, b=10, l=10, r=10),
            yaxis=dict(autorange="reversed"),
        )
        st.plotly_chart(fig2, use_container_width=True)
    else:
        st.info("No packets captured yet.")

st.markdown("---")

# --------------------------------------------------------------------------------------
# Suspicious traffic highlight
# --------------------------------------------------------------------------------------
if suspicious_count > 0:
    st.subheader("Suspicious Traffic Detected")
    sus_df = df[df["suspicious"] == True][
        ["timestamp", "src_ip", "dst_ip", "protocol", "src_port", "dst_port", "suspicious_reason"]
    ].tail(20)
    st.dataframe(sus_df, use_container_width=True, hide_index=True)
    st.markdown("---")

# --------------------------------------------------------------------------------------
# Packet log table
# --------------------------------------------------------------------------------------
st.subheader(f"Packet Log ({len(df_view)} shown / {total} captured)")

if not df_view.empty:
    display_df = df_view.sort_values("timestamp", ascending=False).copy()

    def highlight_suspicious(row):
        if row.get("suspicious"):
            return ["background-color: #3b0f0f"] * len(row)
        return [""] * len(row)

    show_cols = ["timestamp", "src_ip", "dst_ip", "protocol", "size", "src_port", "dst_port", "suspicious"]
    styled = display_df[show_cols].tail(500).style.apply(highlight_suspicious, axis=1)
    st.dataframe(styled, use_container_width=True, height=420, hide_index=True)
else:
    st.info("No packets to display. Click Start in the sidebar to begin capturing (requires admin/root).")

# --------------------------------------------------------------------------------------
# Export controls
# --------------------------------------------------------------------------------------
st.markdown("---")
e1, e2 = st.columns(2)

if not df.empty:
    csv_buffer = io.StringIO()
    df.to_csv(csv_buffer, index=False)
    e1.download_button(
        "Download Full Log (CSV)",
        data=csv_buffer.getvalue(),
        file_name=f"packet_log_{time.strftime('%Y%m%d_%H%M%S')}.csv",
        mime="text/csv",
        use_container_width=True,
    )

    report_lines = [
        "SMART NETWORK PACKET ANALYZER - SUMMARY REPORT",
        f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"Total Packets Captured: {total}",
        f"TCP: {tcp_count}  |  UDP: {udp_count}  |  ICMP: {icmp_count}",
        f"Suspicious Packets Flagged: {suspicious_count}",
        "",
        "Top Source IPs:",
    ]
    for ip, cnt in Counter(df["src_ip"]).most_common(10):
        report_lines.append(f"  {ip}: {cnt} packets")

    if suspicious_count > 0:
        report_lines.append("")
        report_lines.append("Suspicious Ports Watch-list Reference:")
        for port, reason in SUSPICIOUS_PORTS.items():
            report_lines.append(f"  {port}: {reason}")

    report_text = "\n".join(report_lines)
    e2.download_button(
        "Download Summary Report (TXT)",
        data=report_text,
        file_name=f"packet_report_{time.strftime('%Y%m%d_%H%M%S')}.txt",
        mime="text/plain",
        use_container_width=True,
    )
else:
    e1.button("Download Full Log (CSV)", disabled=True, use_container_width=True)
    e2.button("Download Summary Report (TXT)", disabled=True, use_container_width=True)

# --------------------------------------------------------------------------------------
# Auto-refresh loop
# --------------------------------------------------------------------------------------
if st.session_state.capturing and auto_refresh:
    time.sleep(refresh_rate)
    st.rerun()