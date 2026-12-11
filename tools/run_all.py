"""Offline, read-only audit pipeline; never invokes the AWS collector."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analyzers.common import FIXED_TIME, write_json
from analyzers.aws_audit import audit as aws_audit
from analyzers.network_audit import audit as network_audit
from tools.aggregate import aggregate
from tools.validate import validate


def run_json(command):
    result = subprocess.run(command, cwd=ROOT, capture_output=True, encoding="utf-8-sig", check=True)
    return json.loads(result.stdout)


def linux_report(scenario, skip_docker, fixed_time):
    if not skip_docker and shutil.which("docker"):
        image = f"infraguard-linux-{scenario}"
        try:
            found = subprocess.run(["docker", "image", "inspect", image], capture_output=True, timeout=10)
            if found.returncode == 0:
                report = run_json(["docker", "run", "--rm", "--pull=never", "--network=none", "--read-only", "-v", f"{ROOT / 'scripts/linux'}:/audit:ro", image, "bash", "/audit/linux_audit.sh", "--scenario", scenario, "--fixed-time", fixed_time])
                report["target"] = "docker:" + image
                return report
        except (subprocess.TimeoutExpired, OSError):
            pass
        print("로컬 Docker 이미지 없음: 다운로드 없이 fixture 사용", file=sys.stderr)
    if sys.platform == "win32":
        if not shutil.which("wsl"):
            raise RuntimeError("Linux 권한 검증을 위한 WSL 또는 Linux 환경이 필요합니다")
        wslroot = "/mnt/" + ROOT.drive[0].lower() + ROOT.as_posix()[2:]
        return run_json(["wsl", "-d", "Ubuntu", "-u", "root", "--", "bash", wslroot + "/tools/linux_fixture.sh", wslroot, scenario, fixed_time])
    if not shutil.which("bash"):
        raise RuntimeError("Bash가 필요합니다")
    prefix = ["sudo", "-n"] if hasattr(os, "geteuid") and os.geteuid() != 0 and shutil.which("sudo") else []
    return run_json(prefix + ["bash", str(ROOT / "tools/linux_fixture.sh"), str(ROOT), scenario, fixed_time])


def run(skip_docker=False, skip_windows=False, fixed_time=FIXED_TIME):
    powershell = shutil.which("pwsh") or shutil.which("powershell")
    for scenario in ("vulnerable", "hardened"):
        reports = {"linux": linux_report(scenario, skip_docker, fixed_time),
                   "aws": aws_audit(ROOT / "samples/aws" / scenario, scenario, fixed_time),
                   "network": network_audit(ROOT / "samples/network" / scenario, scenario, fixed_time)}
        if not skip_windows and powershell:
            reports["windows"] = run_json([powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ROOT / "scripts/windows/windows_audit.ps1"), "-Mode", "Facts", "-FactsFile", str(ROOT / f"samples/windows/{scenario}.facts.json"), "-Scenario", scenario, "-FixedTime", fixed_time])
        else:
            print("Windows 건너뜀: 기존 리포트 유지, 없으면 미실행 표시")
        pcap_path = ROOT / f"samples/pcap/{scenario}.pcap"
        if pcap_path.exists() and (ROOT / "analyzers/pcap_audit.py").exists():
            from analyzers.pcap_audit import audit as pcap_audit
            reports["pcap"] = pcap_audit(pcap_path, scenario, fixed_time)
        for module, report in reports.items():
            if hasattr(report, "__dataclass_fields__"):
                from dataclasses import asdict
                report = asdict(report)
            validate(report)
            write_json(ROOT / f"reports/{module}.{scenario}.json", report)
            print(f"완료: {module}.{scenario}")
    for path in sorted((ROOT / "reports").glob("*.json")):
        validate(json.loads(path.read_text(encoding="utf-8-sig")))
    combined = aggregate(ROOT / "reports", fixed_time)
    write_json(ROOT / "web/public/data/combined.json", combined)
    print("전체 리포트 검증·집계 완료")
    return combined


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-docker", action="store_true")
    parser.add_argument("--skip-windows", action="store_true")
    parser.add_argument("--fixed-time", default=FIXED_TIME)
    args = parser.parse_args()
    run(args.skip_docker, args.skip_windows, args.fixed_time)
