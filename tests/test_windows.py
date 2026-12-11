import json
from pathlib import Path
import shutil
import subprocess
import pytest
from tools.validate import validate

SHELL = shutil.which("pwsh") or shutil.which("powershell")
ROOT = Path(__file__).resolve().parents[1]


def run_facts(path, scenario):
    if not SHELL: pytest.skip("PowerShell 없음")
    output = subprocess.check_output([SHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ROOT / "scripts/windows/windows_audit.ps1"), "-Mode", "Facts", "-FactsFile", str(path), "-Scenario", scenario, "-FixedTime", "2026-12-12T00:00:00Z"], encoding="utf-8-sig")
    return json.loads(output)


@pytest.mark.parametrize("scenario,status", [("vulnerable", "FAIL"), ("hardened", "PASS")])
def test_windows_facts(scenario, status):
    report = run_facts(ROOT / f"samples/windows/{scenario}.facts.json", scenario)
    validate(report)
    assert len(report["findings"]) == 12
    assert {f["status"] for f in report["findings"]} == {status}, report["findings"]


def test_windows_missing_facts(tmp_path):
    path = tmp_path / "missing.json"
    path.write_text('{}', encoding="utf-8")
    report = run_facts(path, "hardened")
    assert {f["status"] for f in report["findings"]} == {"ERROR"}
