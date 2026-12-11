from dataclasses import asdict
import pytest
from analyzers.network_audit import audit, parse_iptables, contains, check_net_01, check_net_05, port_set
from tools.validate import validate


@pytest.mark.parametrize("scenario,status", [("vulnerable", "FAIL"), ("hardened", "PASS")])
def test_scenarios(scenario, status):
    report = audit(f"samples/network/{scenario}", scenario)
    validate(asdict(report))
    assert len(report.findings) == 10
    assert {f.status for f in report.findings} == {status}


def test_filter_table_ranges_and_unknown():
    parsed = parse_iptables('*nat\n:INPUT ACCEPT [0:0]\nCOMMIT\n*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m multiport --dports 20:22,3389 --comment "demo" -j ACCEPT\nCOMMIT')
    assert parsed[0]["INPUT"] == "DROP"
    assert parsed[1][0].ports == {20, 21, 22, 3389}
    assert parsed[2] and "--comment" in parsed[2][0]
    assert len(port_set("0:65535")) == 65536


def test_shadow_respects_state_interface_and_nonterminal_log():
    parsed = parse_iptables('*filter\n:INPUT DROP [0:0]\n-A INPUT -i lo -j ACCEPT\n-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n-A INPUT -j LOG\n-A INPUT -p tcp --dport 22 -j DROP\nCOMMIT')
    assert check_net_05({"firewall": parsed})[0] == "PASS"
    assert not contains(parsed[1][0], parsed[1][-1])


def test_final_deny_must_be_unconditional():
    parsed = parse_iptables('*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -s 10.0.0.0/8 -j DROP\nCOMMIT')
    assert check_net_01({"firewall": parsed})[0] == "FAIL"


def test_missing_and_invalid(tmp_path):
    assert {f.status for f in audit(tmp_path, "hardened").findings} == {"NA"}
    (tmp_path / "iptables.rules").write_text("*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp --dport bad -j ACCEPT\nCOMMIT")
    assert audit(tmp_path, "hardened").findings[0].status == "ERROR"
