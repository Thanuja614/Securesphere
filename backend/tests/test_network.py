"""Tests for passive Scapy PCAP analysis, DGA DNS detection, and network summary APIs."""

from __future__ import annotations

from fastapi.testclient import TestClient
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.utils import wrpcap


def _auth_headers(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "NetOps",
            "organization_slug": "netops",
            "admin_email": "net@netops.example.com",
            "admin_full_name": "Network Sec",
            "password": "Str0ng!Password#2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "netops",
            "email": "net@netops.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_passive_scapy_pcap_analysis_and_flow_anomaly_detection(
    client: TestClient,
    tmp_path,
) -> None:
    headers = _auth_headers(client)

    # Construct a controlled synthetic lab PCAP containing normal TCP + DGA-like DNS + suspicious port
    pkts = [
        IP(src="10.10.1.5", dst="10.10.2.20") / TCP(sport=51000, dport=443),
        IP(src="10.10.1.9", dst="198.51.100.44") / TCP(sport=52000, dport=4444),
        IP(src="10.10.1.9", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="xq9z8k2m4v7p1w3n9a.bad-example.net")),
    ]
    pcap_path = tmp_path / "lab_capture.pcap"
    wrpcap(str(pcap_path), pkts)

    pcap_resp = client.post(
        "/api/v1/network/analyze-pcap",
        headers=headers,
        files={"file": ("lab_capture.pcap", pcap_path.read_bytes(), "application/vnd.tcpdump.pcap")},
    )
    assert pcap_resp.status_code == 201
    assert pcap_resp.json()["extracted_flows"] == 3
    assert pcap_resp.json()["anomalous_flows"] == 2

    anomalies = client.get("/api/v1/network/flows?anomalous_only=true", headers=headers).json()
    assert anomalies["total"] == 2

    summary = client.get("/api/v1/network/summary", headers=headers).json()
    assert summary["total_flows"] == 3
    assert summary["protocol_distribution"]["DNS"] == 1
