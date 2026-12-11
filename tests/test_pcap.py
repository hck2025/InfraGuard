from dataclasses import asdict
import ipaddress
from pathlib import Path
import pytest
from analyzers.common import dumps
from analyzers.pcap_audit import audit, check_pcp_01, check_pcp_02, check_pcp_04
from analyzers.pcap_io import Packet, read_classic, write_classic
from samples.pcap.generate import generate
from tools.validate import validate


@pytest.mark.parametrize("scenario,status", [("vulnerable", "FAIL"), ("hardened", "PASS")])
def test_pcap_scenarios(scenario, status, tmp_path):
    generate(tmp_path)
    report = audit(tmp_path / f"{scenario}.pcap", scenario)
    validate(asdict(report))
    assert len(report.findings) == 5
    assert {f.status for f in report.findings} == {status}
    assert "FAKE_PASSWORD_ONLY" not in dumps(report)
    assert "RkFLRTpGQUtFX09OTFk=" not in dumps(report)
    for p in read_classic(tmp_path / f"{scenario}.pcap"):
        for value in (p.source, p.destination):
            assert any(ipaddress.ip_address(value) in ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "192.168.0.0/16"))


def test_deterministic_generation_and_fallback(tmp_path):
    generate(tmp_path, "stdlib")
    before = {p.name: p.read_bytes() for p in tmp_path.glob("*.pcap")}
    generate(tmp_path, "stdlib")
    assert before == {p.name: p.read_bytes() for p in tmp_path.glob("*.pcap")}


def test_sliding_boundaries_and_retransmissions():
    packets = [Packet(float(n), "10.0.0.1", "10.0.0.2", "TCP", 4000 + n, 100 + n, 2, n) for n in range(20)]
    assert check_pcp_01(packets[:19])[0] == "PASS"
    assert check_pcp_01(packets)[0] == "FAIL"
    packets[-1].time = 80
    assert check_pcp_01(packets)[0] == "PASS"
    ssh = [Packet(float(n), "10.0.0.1", "10.0.0.2", "TCP", 5000 + n, 22, 2, n) for n in range(10)]
    assert check_pcp_02(ssh[:9])[0] == "PASS"
    assert check_pcp_02(ssh)[0] == "FAIL"
    assert check_pcp_02([ssh[0]] * 20)[0] == "PASS"


def test_dns_threshold_and_bad_file(tmp_path):
    dns = [Packet(n, "10.0.0.1", "10.0.0.53", "UDP", 6000 + n, 53, query="a" * 40 + ".lab.test") for n in range(5)]
    assert check_pcp_04(dns[:4])[0] == "PASS"
    assert check_pcp_04(dns)[0] == "FAIL"
    path = tmp_path / "bad.pcap"
    path.write_bytes(b"bad")
    assert {f.status for f in audit(path, "hardened").findings} == {"ERROR"}


def test_scapy_and_classic_codec_agree(tmp_path):
    pytest.importorskip("scapy")
    from samples.pcap.generate import sample_packets
    from analyzers.pcap_io import read_packets
    path = tmp_path / "roundtrip.pcap"
    write_classic(path, sample_packets("vulnerable"))
    assert read_packets(path)[0] == read_classic(path)
