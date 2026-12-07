from app.engines.network_analyzer import analyze_pcap_bytes

def test_empty_pcap_bytes() -> None:
    res = analyze_pcap_bytes(b'')
    assert res == []
