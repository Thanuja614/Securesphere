"""Passive Scapy PCAP metadata extractor and network/DNS anomaly heuristic engine."""

from __future__ import annotations

import io
import math
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.utils import rdpcap

SUSPICIOUS_PORTS = {4444, 5555, 6667, 1337, 31337, 9001, 9050}


@dataclass(slots=True)
class FlowRecord:
    observed_at: datetime
    source_ip: str
    destination_ip: str
    destination_port: int
    protocol: str
    bytes_sent: int
    bytes_received: int
    packet_count: int
    dns_query: str | None = None
    anomaly_score: float = 0.0
    is_anomalous: bool = False
    anomaly_reason: str | None = None


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits/char) for DNS label DGA detection."""
    clean = text.strip().lower()
    if not clean:
        return 0.0
    counts = Counter(clean)
    length = len(clean)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def score_flow_anomaly(
    *,
    destination_port: int,
    bytes_sent: int,
    dns_query: str | None,
) -> tuple[float, bool, str | None]:
    """Compute explainable anomaly score (0-100) for passive network flow metadata."""
    reasons: list[str] = []
    score = 0.0

    if destination_port in SUSPICIOUS_PORTS:
        score += 48.0
        reasons.append(f"Uncommon C2/tunnel port {destination_port}")

    if bytes_sent >= 50_000_000:
        score += 42.0
        reasons.append("High outbound byte volume (>= 50 MB)")

    if dns_query:
        leftmost_label = dns_query.split(".")[0]
        ent = shannon_entropy(leftmost_label)
        if len(leftmost_label) >= 14 and ent >= 3.6:
            score += 46.0
            reasons.append(f"High-entropy DNS label (entropy={ent:.2f}, DGA-like)")

    score = round(min(100.0, score), 2)
    return score, score >= 40.0, "; ".join(reasons) if reasons else None


def analyze_pcap_bytes(pcap_bytes: bytes) -> list[FlowRecord]:
    """Safely parse authorized offline PCAP capture bytes into passive flow records via Scapy."""
    packets = rdpcap(io.BytesIO(pcap_bytes))
    grouped: dict[tuple[str, str, int, str], dict] = defaultdict(
        lambda: {"bytes": 0, "packets": 0, "dns": None, "ts": datetime.now(UTC)}
    )

    for pkt in packets:
        if not pkt.haslayer(IP):
            continue
        ip_layer = pkt[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        proto = "OTHER"
        dport = 0
        dns_q: str | None = None

        if pkt.haslayer(TCP):
            proto = "TCP"
            dport = int(pkt[TCP].dport)
        elif pkt.haslayer(UDP):
            proto = "UDP"
            dport = int(pkt[UDP].dport)
            if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
                raw_q = pkt[DNSQR].qname
                dns_q = raw_q.decode("utf-8", errors="ignore").rstrip(".")
                proto = "DNS"
        elif pkt.haslayer(ICMP):
            proto = "ICMP"

        bucket = grouped[(src_ip, dst_ip, dport, proto)]
        bucket["bytes"] += len(pkt)
        bucket["packets"] += 1
        if dns_q:
            bucket["dns"] = dns_q
        if hasattr(pkt, "time"):
            bucket["ts"] = datetime.fromtimestamp(float(pkt.time), tz=UTC)

    records: list[FlowRecord] = []
    for (src_ip, dst_ip, dport, proto), stats in grouped.items():
        score, anomalous, reason = score_flow_anomaly(
            destination_port=dport,
            bytes_sent=stats["bytes"],
            dns_query=stats["dns"],
        )
        records.append(
            FlowRecord(
                observed_at=stats["ts"],
                source_ip=src_ip,
                destination_ip=dst_ip,
                destination_port=dport,
                protocol=proto,
                bytes_sent=stats["bytes"],
                bytes_received=0,
                packet_count=stats["packets"],
                dns_query=stats["dns"],
                anomaly_score=score,
                is_anomalous=anomalous,
                anomaly_reason=reason,
            )
        )
    return records
