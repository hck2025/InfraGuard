from dataclasses import asdict
from pathlib import Path
import pytest
from analyzers.aws_audit import audit, check_aws_05, check_aws_11, check_aws_02
from analyzers.common import dumps
from tools.validate import validate


@pytest.mark.parametrize("scenario,status", [("vulnerable", "FAIL"), ("hardened", "PASS")])
def test_aws_scenarios(scenario, status):
    report = audit(Path("samples/aws") / scenario, scenario)
    validate(asdict(report))
    assert len(report.findings) == 16
    assert {f.status for f in report.findings} == {status}
    assert "FAKE_PASSWORD_ONLY" not in dumps(report)
    assert "AKIAEXAMPLEFAKEKEY01" not in dumps(report)


def test_aws_missing_input(tmp_path):
    assert {f.status for f in audit(tmp_path, "vulnerable").findings} == {"ERROR"}


def test_ipv6_and_group_admin_policy():
    data = {"ec2": {"SecurityGroups": [{"GroupId": "test", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 20, "ToPort": 30, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]}]}}
    assert check_aws_05(data)[0] == "FAIL"
    data = {"iam": {"Users": [], "Groups": [{"AttachedPolicies": [{"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]}]}}
    assert check_aws_11(data)[0] == "FAIL"


def test_tls_condition_is_not_access_restriction():
    data = {"s3": {"Buckets": [{"Name": "demo", "Policy": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Condition": {"Bool": {"aws:SecureTransport": "true"}}}]}}]}}
    assert check_aws_02(data)[0] == "FAIL"
