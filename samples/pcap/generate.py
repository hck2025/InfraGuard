"""Synthesize deterministic private-IP traffic locally. Never sends packets."""
import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from analyzers.pcap_io import Packet, write_classic

BASE = 1797033600


def sample_packets(scenario):
    packets = [Packet(BASE + n * 10, "192.168.1.10", "10.0.0.10", "TCP", 40000 + n, 443, 2, n + 1) for n in range(12)]
    packets += [Packet(BASE + n * 12 + 1, "192.168.1.10", "10.0.0.53", "UDP", 45000 + n, 53, query="intranet.lab.test") for n in range(5)]
    if scenario == "vulnerable":
        packets += [Packet(BASE + n, "10.0.0.66", "10.0.0.10", "TCP", 50000 + n, 1000 + n, 2, n) for n in range(25)]
        packets += [Packet(BASE + n * 2, "10.0.0.67", "10.0.0.10", "TCP", 51000 + n, 22, 2, n) for n in range(12)]
        packets += [Packet(BASE + 30, "10.0.0.68", "10.0.0.10", "TCP", 52000, 21, 24, 1, b"USER FAKE_USER_ONLY\r\nPASS FAKE_PASSWORD_ONLY\r\n"), Packet(BASE + 31, "10.0.0.68", "10.0.0.10", "TCP", 52001, 23, 24, 1, b"FAKE_TELNET_PASSWORD_ONLY"), Packet(BASE + 32, "10.0.0.68", "10.0.0.10", "TCP", 52002, 80, 24, 1, b"GET / HTTP/1.1\r\nAuthorization: Basic RkFLRTpGQUtFX09OTFk=\r\n\r\n")]
        label = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKL"
        packets += [Packet(BASE + n * 3, "10.0.0.69", "10.0.0.53", "UDP", 53000 + n, 53, query=f"{label}{n}.lab.test") for n in range(7)]
    return sorted(packets, key=lambda p: (p.time, p.source, p.sport))


def generate(output, backend="auto"):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    try:
        if backend == "stdlib": raise ImportError
        from scapy.all import DNS, DNSQR, Ether, IP, Raw, TCP, UDP, wrpcap
        writer = "scapy"
    except ImportError:
        if backend == "scapy": raise RuntimeError("scapy가 설치되어 있지 않습니다") from None
        writer = "stdlib-classic-pcap"
    for scenario in ("vulnerable", "hardened"):
        packets = sample_packets(scenario)
        path = output / f"{scenario}.pcap"
        if writer == "scapy":
            built = []
            for p in packets:
                packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=p.source, dst=p.destination, id=1, ttl=64)
                packet /= TCP(sport=p.sport, dport=p.dport, flags=p.flags, seq=p.sequence, window=8192) if p.protocol == "TCP" else UDP(sport=p.sport, dport=p.dport)
                if p.query: packet /= DNS(id=1, rd=1, qd=DNSQR(qname=p.query, qtype="A"))
                elif p.payload: packet /= Raw(p.payload)
                packet.time = p.time
                built.append(packet)
            wrpcap(str(path), built)
        else:
            write_classic(path, packets)
        print(f"{scenario}: {len(packets)} packets ({writer})")
    return writer


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path(__file__).parent)
    parser.add_argument("--backend", choices=("auto", "scapy", "stdlib"), default="auto")
    args = parser.parse_args()
    generate(args.output, args.backend)
