"""Offline traffic heuristics; thresholds are indicators, not proof of intrusion."""
import argparse
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
import math
from pathlib import Path
import re

from analyzers.common import FIXED_TIME, Finding, Report, dumps, mask
from analyzers.pcap_io import read_packets

CHECKS = [
    ("포트 스캔", "high", "60초 내 같은 출발지·목적지에 20개 이상 SYN 목적지 포트 없음", "스캔 출발지를 조사하고 관리망 접근을 제한하세요."),
    ("SSH 무차별 대입", "high", "60초 내 같은 출발지·목적지 SSH 새 연결 10개 미만", "SSH 접속 로그를 확인하고 키 인증·접속 제한을 적용하세요."),
    ("평문 자격증명", "high", "FTP USER/PASS, Telnet 페이로드, HTTP Basic 없음", "SFTP·SSH·HTTPS로 전환하고 노출된 자격증명을 교체하세요."),
    ("DNS 터널링 의심", "medium", "긴 레이블(40자) 또는 고엔트로피(4.0) 질의가 출발지별 5개 미만", "DNS 질의와 단말 프로세스를 조사하고 허용 DNS를 제한하세요."),
    ("평문 프로토콜 사용", "low", "21/23/80 포트 트래픽 없음", "평문 프로토콜을 암호화된 프로토콜로 전환하세요."),
]
DNS_THRESHOLD = 5


def sliding_peaks(packets, key_value, predicate, deduplicate=False):
    windows, peaks, seen = defaultdict(deque), defaultdict(int), set()
    for packet in sorted(packets, key=lambda p: p.time):
        if not predicate(packet): continue
        key, value = key_value(packet)
        if deduplicate:
            identity = (key, value)
            if identity in seen: continue
            seen.add(identity)
        window = windows[key]
        while window and packet.time - window[0][0] > 60: window.popleft()
        window.append((packet.time, value))
        peaks[key] = max(peaks[key], len({v for _, v in window}))
    return peaks


def syn(packet):
    return packet.protocol == "TCP" and packet.flags & 2 and not packet.flags & 16


def indicator(values, threshold, label):
    bad = {f"{src} → {dst}": count for (src, dst), count in values.items() if count >= threshold}
    return ("FAIL" if bad else "PASS", f"{label}, 임계값={threshold}, 최대={max(values.values(), default=0)}, 의심 대상={bad}")


def check_pcp_01(packets):
    peaks = sliding_peaks(packets, lambda p: ((p.source, p.destination), p.dport), syn)
    return indicator(peaks, 20, "60초 슬라이딩 윈도우 내 고유 SYN 목적지 포트")


def check_pcp_02(packets):
    peaks = sliding_peaks(packets, lambda p: ((p.source, p.destination), (p.sport, p.sequence)), lambda p: syn(p) and p.dport == 22, True)
    return indicator(peaks, 10, "60초 내 SSH 새 연결(동일 SYN 재전송 제외)")


def check_pcp_03(packets):
    evidence = []
    for packet in packets:
        if packet.protocol != "TCP": continue
        payload = packet.payload.decode("latin-1")
        found = []
        if 21 in (packet.sport, packet.dport):
            found += [f"FTP {m[0]} {mask(m[1])}" for m in re.findall(r"(?:^|[\r\n])(USER|PASS)\s+([^\r\n]+)", payload, re.I)]
        if 23 in (packet.sport, packet.dport) and payload: found.append("Telnet " + mask(payload))
        found += ["HTTP Basic " + mask(m) for m in re.findall(r"Authorization:\s*Basic\s+([^\r\n]+)", payload, re.I)]
        if found: evidence.append(f"{packet.source} → {packet.destination}: {', '.join(found)}")
    return ("FAIL" if evidence else "PASS", f"평문 자격증명 지표 {len(evidence)}패킷; " + "; ".join(evidence[:10]))


def entropy(value):
    if not value: return 0
    return -sum((n / len(value)) * math.log2(n / len(value)) for n in Counter(value).values())


def check_pcp_04(packets):
    counts = Counter()
    for p in packets:
        labels = p.query.rstrip(".").split(".")
        if p.query and any(len(label) >= 40 or entropy(label) >= 4.0 for label in labels): counts[(p.source, p.destination)] += 1
    return indicator(counts, DNS_THRESHOLD, "레이블 길이 40자 이상 또는 엔트로피 4.0 이상 DNS 질의")


def check_pcp_05(packets):
    counts = Counter(port for p in packets if p.protocol in ("TCP", "UDP") for port in {p.sport, p.dport} & {21, 23, 80})
    return ("FAIL" if counts else "PASS", f"평문 프로토콜 포트별 패킷 수: {dict(sorted(counts.items()))}")


def audit(path, scenario, fixed_time=FIXED_TIME):
    try:
        packets, backend = read_packets(path)
        if not packets: raise ValueError("분석 가능한 IPv4 패킷 없음")
        error = None
    except (OSError, ValueError, EOFError) as exc:
        packets, backend, error = [], "unavailable", f"PCAP 읽기 실패: {type(exc).__name__}: {exc}"
    findings = []
    for n, (title, severity, expected, remediation) in enumerate(CHECKS, 1):
        status, evidence = ("ERROR", error) if error else globals()[f"check_pcp_{n:02}"](packets)
        findings.append(Finding(f"PCP-{n:02}", title, severity, status, evidence, expected, remediation, "트래픽 분석"))
    sources = Counter(p.source for p in packets)
    timeline = Counter(datetime.fromtimestamp(int(p.time // 10) * 10, timezone.utc).strftime("%H:%M:%S") for p in packets)
    extras = {"reader": backend, "packet_count": len(packets), "top_sources": [{"ip": ip, "count": count} for ip, count in sorted(sources.items(), key=lambda item: (-item[1], item[0]))[:10]], "timeline": [{"time": time, "count": count} for time, count in sorted(timeline.items())]}
    return Report("pcap", scenario, "synthetic:pcap/" + Path(path).name, findings, fixed_time, extras=extras)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path)
    parser.add_argument("--scenario", choices=("vulnerable", "hardened"), required=True)
    parser.add_argument("--fixed-time", default=FIXED_TIME)
    args = parser.parse_args()
    print(dumps(audit(args.path, args.scenario, args.fixed_time)), end="")
