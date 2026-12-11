"""Read-only iptables-save, server WireGuard and OpenVPN config analysis."""
import argparse
from dataclasses import dataclass, field
import ipaddress
from pathlib import Path
import shlex

from analyzers.common import FIXED_TIME, Finding, Report, dumps

CHECKS = [
    ("방화벽 INPUT 기본 정책", "high", "INPUT 기본 정책을 DROP/REJECT으로 설정하세요."),
    ("관리 포트 전체 공개", "high", "관리 포트 출발지를 관리망으로 제한하세요."),
    ("any-any 허용 룰", "high", "조건 없는 ACCEPT 룰을 제거하세요."),
    ("DB 포트 외부 노출", "high", "DB 포트는 내부 애플리케이션 대역에만 허용하세요."),
    ("섀도잉(무효) 룰", "medium", "앞선 광범위 룰과 겹치는 룰의 순서·범위를 검토하세요."),
    ("거부 트래픽 로깅", "low", "거부 전 LOG 룰을 추가하세요."),
    ("WireGuard AllowedIPs 과다 허용", "medium", "서버 Peer의 AllowedIPs를 해당 Peer 주소로 제한하세요."),
    ("WireGuard PresharedKey 사용", "low", "모든 Peer에 별도의 PresharedKey를 설정하세요."),
    ("OpenVPN 암호 알고리즘", "high", "AES-GCM 등 강한 암호와 SHA256 이상을 사용하세요."),
    ("OpenVPN TLS 보호", "medium", "tls-crypt/tls-auth 및 tls-version-min 1.2 이상을 설정하세요."),
]


@dataclass
class Rule:
    chain: str
    source: str = "0.0.0.0/0"
    destination: str = "0.0.0.0/0"
    protocol: str = "all"
    ports: set[int] = field(default_factory=set)
    interface: str | None = None
    target: str = ""
    states: set[str] = field(default_factory=set)
    unknown: list[str] = field(default_factory=list)
    line: int = 0


def port_set(value):
    result = set()
    for item in value.split(","):
        bounds = item.replace("-", ":").split(":")
        if len(bounds) == 1:
            result.add(int(item))
        else:
            result.update(range(int(bounds[0] or 0), int(bounds[1] or 65535) + 1))
    if any(p < 0 or p > 65535 for p in result):
        raise ValueError("포트 범위 오류")
    return result


def parse_iptables(text):
    policies, rules, warnings = {}, [], []
    active = False
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if line.startswith("*"):
            active = line == "*filter"
            continue
        if line == "COMMIT":
            active = False
        if not active or not line or line.startswith("#"):
            continue
        tokens = shlex.split(line)
        if line.startswith(":"):
            policies[tokens[0][1:]] = tokens[1]
        elif tokens[:1] == ["-A"]:
            rule = Rule(tokens[1], line=number)
            i = 2
            while i < len(tokens):
                option = tokens[i]
                if option in ("-s", "--source", "-d", "--destination", "-p", "--protocol", "--dport", "--dports", "-i", "--in-interface", "-j", "--jump", "--state", "--ctstate", "-m"):
                    if i + 1 >= len(tokens):
                        raise ValueError(f"{number}행 옵션 값 누락")
                    value = tokens[i + 1]
                    if option in ("-s", "--source"): rule.source = str(ipaddress.ip_network(value, strict=False))
                    elif option in ("-d", "--destination"): rule.destination = str(ipaddress.ip_network(value, strict=False))
                    elif option in ("-p", "--protocol"): rule.protocol = value.lower()
                    elif option in ("--dport", "--dports"): rule.ports = port_set(value)
                    elif option in ("-i", "--in-interface"): rule.interface = value
                    elif option in ("-j", "--jump"): rule.target = value
                    elif option in ("--state", "--ctstate"): rule.states = set(value.upper().split(","))
                    elif value not in ("tcp", "udp", "multiport", "state", "conntrack", "comment"): rule.unknown.append("-m " + value)
                    i += 2
                else:
                    rule.unknown.append(option)
                    i += 1
            if rule.unknown:
                warnings.append(f"{number}행 미해석 옵션: {' '.join(rule.unknown)}")
            rules.append(rule)
    if "INPUT" not in policies:
        raise ValueError("filter INPUT 체인 없음")
    return policies, rules, warnings


def broad(rule):
    return ipaddress.ip_network(rule.source).prefixlen == 0


def established(rule):
    return bool(rule.states) and rule.states <= {"ESTABLISHED", "RELATED"}


def unconditional(rule):
    return broad(rule) and ipaddress.ip_network(rule.destination).prefixlen == 0 and rule.protocol in ("all", "0") and not rule.ports and not rule.interface and not rule.states and not rule.unknown


def result(bad, label):
    return ("FAIL" if bad else "PASS", f"{label}: {bad}")


def check_net_01(d):
    policies, rules, _ = d["firewall"]
    input_rules = [r for r in rules if r.chain == "INPUT"]
    good = policies["INPUT"] in ("DROP", "REJECT") or bool(input_rules) and input_rules[-1].target in ("DROP", "REJECT") and unconditional(input_rules[-1])
    return ("PASS" if good else "FAIL", f"INPUT 정책={policies['INPUT']}, 마지막 target={input_rules[-1].target if input_rules else '없음'}")


def exposed(d, ports):
    return [r.line for r in d["firewall"][1] if r.chain != "OUTPUT" and r.target == "ACCEPT" and broad(r) and r.interface != "lo" and not established(r) and r.protocol in ("all", "0", "tcp", "6") and (not r.ports or r.ports & set(ports))]


def check_net_02(d):
    return result(exposed(d, (22, 3389, 5985, 5986)), "공개 관리 포트 룰 행")


def check_net_03(d):
    return result([r.line for r in d["firewall"][1] if r.target == "ACCEPT" and broad(r) and ipaddress.ip_network(r.destination).prefixlen == 0 and r.protocol in ("all", "0") and not r.ports and r.interface != "lo" and not established(r)], "any-any 룰 행")


def check_net_04(d):
    return result(exposed(d, (3306, 5432, 1433, 27017, 6379)), "공개 DB 포트 룰 행")


def contains(a, b):
    if a.unknown or b.unknown:
        return False
    return (a.chain == b.chain and a.target in ("ACCEPT", "DROP", "REJECT") and b.target in ("ACCEPT", "DROP", "REJECT")
            and ipaddress.ip_network(b.source).subnet_of(ipaddress.ip_network(a.source))
            and ipaddress.ip_network(b.destination).subnet_of(ipaddress.ip_network(a.destination))
            and (a.protocol in ("all", "0") or a.protocol == b.protocol)
            and (not a.ports or bool(b.ports) and b.ports <= a.ports)
            and (not a.interface or a.interface == b.interface)
            and (not a.states or bool(b.states) and b.states <= a.states))


def check_net_05(d):
    rules = d["firewall"][1]
    return result([(a.line, b.line) for i, b in enumerate(rules) for a in rules[:i] if a.target != b.target and contains(a, b)], "섀도잉 행 쌍")


def check_net_06(d):
    lines = [r.line for r in d["firewall"][1] if r.target == "LOG"]
    return ("PASS" if lines else "FAIL", f"LOG 룰 행: {lines}")


def parse_wireguard(text):
    peers, current = [], None
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line.startswith("["):
            current = {} if line.lower() == "[peer]" else None
            if current is not None: peers.append(current)
        elif current is not None and "=" in line:
            key, value = line.split("=", 1)
            current[key.strip().lower()] = value.strip()
    return peers


def check_net_07(d):
    peers = d["wireguard"]
    bad = [i + 1 for i, p in enumerate(peers) if not p.get("allowedips") or any(ipaddress.ip_network(n.strip(), strict=False).prefixlen == 0 for n in p["allowedips"].split(","))]
    return result(bad or (["Peer 없음"] if not peers else []), "과도한 AllowedIPs Peer")


def check_net_08(d):
    peers = d["wireguard"]
    return result([i + 1 for i, p in enumerate(peers) if not p.get("presharedkey")] or (["Peer 없음"] if not peers else []), "PresharedKey 미설정 Peer")


def parse_openvpn(text):
    directives = {}
    for line in text.splitlines():
        tokens = shlex.split(line.split("#", 1)[0].split(";", 1)[0])
        if tokens: directives.setdefault(tokens[0].lower(), []).append(tokens[1:])
    return directives


def check_net_09(d):
    config = d["openvpn"]
    ciphers = [c.upper() for k in ("cipher", "data-ciphers", "data-ciphers-fallback") for values in config.get(k, []) for v in values for c in v.split(":")]
    auth = [v.upper() for row in config.get("auth", []) for v in row]
    bad = [c for c in ciphers if any(t in c for t in ("BF-", "DES", "RC4", "NONE"))] + [a for a in auth if a in ("SHA1", "MD5", "NONE")]
    if not ciphers: bad.append("암호 명시 없음: 수동으로 기본값 확인 필요")
    return result(bad, f"cipher={ciphers}, auth={auth}, 취약 설정")


def check_net_10(d):
    config = d["openvpn"]
    version = config.get("tls-version-min", [["0"]])[-1][0]
    good = bool(config.get("tls-crypt") or config.get("tls-auth")) and tuple(map(int, version.split("."))) >= (1, 2)
    return ("PASS" if good else "FAIL", f"TLS 보호={bool(config.get('tls-crypt') or config.get('tls-auth'))}, 최소 버전={version}")


def audit(directory, scenario, fixed_time=FIXED_TIME):
    directory = Path(directory)
    data, errors = {}, {}
    for key, filename, parser in [("firewall", "iptables.rules", parse_iptables), ("wireguard", "wg0.conf", parse_wireguard), ("openvpn", "server.ovpn", parse_openvpn)]:
        try:
            data[key] = parser((directory / filename).read_text(encoding="utf-8"))
        except FileNotFoundError:
            errors[key] = ("NA", f"입력 파일 없음: {filename}")
        except (OSError, ValueError, IndexError) as exc:
            errors[key] = ("ERROR", f"입력 해석 실패: {filename}, {type(exc).__name__}")
    findings = []
    for n, (title, severity, remediation) in enumerate(CHECKS, 1):
        key = "firewall" if n <= 6 else "wireguard" if n <= 8 else "openvpn"
        try:
            status, evidence = errors[key] if key in errors else globals()[f"check_net_{n:02}"](data)
        except (ValueError, TypeError, IndexError) as exc:
            status, evidence = "ERROR", f"설정 값 해석 실패: {type(exc).__name__}"
        if key == "firewall" and key in data and data[key][2]: evidence += "; " + "; ".join(data[key][2])
        findings.append(Finding(f"NET-{n:02}", title, severity, status, evidence, remediation, remediation, "방화벽" if n <= 6 else "VPN"))
    return Report("network", scenario, "fixture:network/" + scenario, findings, fixed_time)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--scenario", required=True, choices=("vulnerable", "hardened"))
    parser.add_argument("--fixed-time", default=FIXED_TIME)
    args = parser.parse_args()
    print(dumps(audit(args.directory, args.scenario, args.fixed_time)), end="")
