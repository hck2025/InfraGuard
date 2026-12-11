from dataclasses import asdict
from pathlib import Path
import pytest
from analyzers.aws_audit import audit, check_aws_05, check_aws_11, check_aws_02, check_aws_10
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


def test_key_age_boundary_and_actual_evidence():
    data = {"meta": {"as_of": "2026-12-12T00:00:00Z"}, "iam": {"Users": [{"UserName": "demo", "AccessKeys": [{"AccessKeyId": "AKIAEXAMPLEFAKEKEY01", "CreateDate": "2026-09-13T00:00:00Z", "Status": "Active"}]}]}}
    assert check_aws_10(data)[0] == "PASS"
    data["iam"]["Users"][0]["AccessKeys"][0]["CreateDate"] = "2026-09-12T23:59:59Z"
    assert check_aws_10(data)[0] == "FAIL"
    report = audit("samples/aws/vulnerable", "vulnerable")
    assert '"HttpTokens": "optional"' in report.findings[6].evidence
