import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import pytest
from tools.validate import validate

ROOT = Path(__file__).resolve().parents[1]


def linux_command(*args):
    if sys.platform == "win32" and shutil.which("wsl"):
        root = "/mnt/" + ROOT.drive[0].lower() + ROOT.as_posix()[2:]
        return ["wsl", "-d", "Ubuntu", "-u", "root", "--", "bash", root + "/tools/linux_fixture.sh", root, *args]
    if not shutil.which("bash"):
        pytest.skip("Bash 환경 없음")
    prefix = ["sudo", "-n"] if hasattr(os, "geteuid") and os.geteuid() != 0 and shutil.which("sudo") else []
    return prefix + ["bash", str(ROOT / "tools/linux_fixture.sh"), str(ROOT), *args]


@pytest.mark.parametrize("scenario,status", [("vulnerable", "FAIL"), ("hardened", "PASS")])
def test_linux_fixture(scenario, status):
    result = subprocess.run(linux_command(scenario), capture_output=True, check=True, encoding="utf-8")
    report = json.loads(result.stdout)
    validate(report)
    assert len(report["findings"]) == 15
    assert {f["status"] for f in report["findings"]} == {status}, [(f["id"], f["status"], f["evidence"]) for f in report["findings"]]


def test_bash_syntax():
    if sys.platform == "win32":
        bash = Path("C:/Program Files/Git/bin/bash.exe")
    else:
        bash = Path(shutil.which("bash") or "/missing")
    if not bash.exists(): pytest.skip("Bash 없음")
    subprocess.run([str(bash), "-n", "scripts/linux/linux_audit.sh"], cwd=ROOT, check=True)
