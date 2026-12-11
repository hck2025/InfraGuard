import json
import pytest
from analyzers.common import Finding, Report, dumps, score, summary
from tools.aggregate import aggregate
from tools.validate import validate


def finding(status="PASS", severity="high"):
    return Finding("AWS-01", "테스트", severity, status, "실제 값", "기대값", "조치", "S3")


def test_weighted_score():
    assert score([finding(), finding("FAIL", "low"), finding("ERROR")]) == 75
    assert score([finding("NA"), finding("MANUAL")]) is None
    assert summary([finding(), finding("ERROR")])["ERROR"] == 1


def test_schema_and_determinism():
    report = Report("aws", "vulnerable", "fixture:test", [finding()])
    validate(json.loads(dumps(report)))
    assert dumps(report) == dumps(report)
    bad = json.loads(dumps(report))
    bad["findings"][0]["kisa_ref"] = "U-99"
    with pytest.raises(Exception):
        validate(bad)


def test_aggregate_missing_and_weighting(tmp_path):
    assert aggregate(tmp_path)["scenarios"]["hardened"]["modules"]["windows"]["status"] == "not_run"
    report = Report("aws", "vulnerable", "fixture:test", [finding(), finding("FAIL", "low")])
    report.findings[1].id = "AWS-02"
    (tmp_path / "aws.vulnerable.json").write_text(dumps(report), encoding="utf-8")
    result = aggregate(tmp_path)["scenarios"]["vulnerable"]
    assert result["score"] == 75
    assert result["modules"]["aws"]["summary"]["FAIL"] == 1
