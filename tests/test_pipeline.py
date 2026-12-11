import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def test_pipeline_is_deterministic_and_offline():
    command = [sys.executable, "tools/run_all.py", "--skip-docker", "--skip-windows"]
    subprocess.run(command, cwd=ROOT, check=True, capture_output=True)
    paths = sorted((ROOT / "reports").glob("*.json")) + [ROOT / "web/public/data/combined.json"]
    first = {p: p.read_bytes() for p in paths}
    subprocess.run(command, cwd=ROOT, check=True, capture_output=True)
    assert {p: p.read_bytes() for p in paths} == first
    combined = json.loads(paths[-1].read_text(encoding="utf-8"))
    assert combined["scenarios"]["hardened"]["score"] == 100
    assert combined["scenarios"]["vulnerable"]["score"] == 0
