"""
sniffer.py
Background packet capture engine using Scapy.
Runs sniffing in a separate thread and pushes parsed packet
dictionaries into a thread-safe queue for the Streamlit UI to consume.
"""

import threading
import time
import queue

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP
    from scapy.arch import get_if_list
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False

# Ports commonly associated with malware, backdoors, or risky exposed services.
# This is a heuristic watch-list, not a definitive threat signature.
SUSPICIOUS_PORTS = {
    4444: "Metasploit default handler",
    31337: "Back Orifice / classic backdoor ('elite')",
    12345: "NetBus trojan",
    12346: "NetBus trojan",
    6667: "IRC (common botnet C2 channel)",
    6666: "IRC backdoor",
    1337: "Common backdoor / leet port",
    666: "Common backdoor",
    9001: "Tor relay/onion traffic",
    5555: "Android Debug Bridge (often unauthenticated)",
    3389: "RDP exposed to network",
    23: "Telnet (unencrypted remote access)",
    2323: "Telnet alt (IoT botnet target, e.g. Mirai)",
    20222: "Common backdoor",
}


class PacketSniffer:
    """Wraps scapy sniff() in a background thread."""

    def __init__(self, packet_queue: queue.Queue, iface: str = None, bpf_filter: str = None):
        self.packet_queue = packet_queue
        self.iface = iface if iface and iface != "Any / Default" else None
        self.bpf_filter = bpf_filter if bpf_filter else None
        self._stop_event = threading.Event()
        self._thread = None

    @staticmethod
    def list_interfaces():
        if not SCAPY_AVAILABLE:
            return []
        try:
            return get_if_list()
        except Exception:
            return []

    def _classify(self, pkt):
        proto = "OTHER"
        sport = dport = None

        if TCP in pkt:
            proto = "TCP"
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
        elif UDP in pkt:
            proto = "UDP"
            sport, dport = pkt[UDP].sport, pkt[UDP].dport
        elif ICMP in pkt:
            proto = "ICMP"

        suspicious = False
        reason = None
        for p in (sport, dport):
            if p in SUSPICIOUS_PORTS:
                suspicious = True
                reason = SUSPICIOUS_PORTS[p]
                break

        return proto, sport, dport, suspicious, reason

    def _on_packet(self, pkt):
        if self._stop_event.is_set():
            return
        try:
            if IP not in pkt:
                return
            proto, sport, dport, suspicious, reason = self._classify(pkt)
            record = {
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "src_ip": pkt[IP].src,
                "dst_ip": pkt[IP].dst,
                "protocol": proto,
                "size": len(pkt),
                "src_port": sport,
                "dst_port": dport,
                "suspicious": suspicious,
                "suspicious_reason": reason,
            }
            self.packet_queue.put(record)
        except Exception:
            # Never let a malformed packet crash the capture thread
            pass

    def _run(self):
        try:
            sniff(
                iface=self.iface,
                filter=self.bpf_filter,
                prn=self._on_packet,
                store=False,
                stop_filter=lambda p: self._stop_event.is_set(),
            )
        except PermissionError:
            self.packet_queue.put({
                "error": "Permission denied. Packet capture requires administrator/root privileges."
            })
        except Exception as e:
            self.packet_queue.put({"error": str(e)})

    def start(self):
        if not SCAPY_AVAILABLE:
            self.packet_queue.put({
                "error": "Scapy is not installed. Run: pip install scapy"
            })
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_event.set()

    def is_running(self):
        return self._thread is not None and self._thread.is_alive()