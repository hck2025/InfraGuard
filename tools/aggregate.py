"""Aggregate available reports; missing modules remain explicitly not_run."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from analyzers.common import FIXED_TIME, MODULES, score, summary, write_json
from tools.validate import validate


def aggregate(directory, fixed_time=FIXED_TIME):
    result = {"generated_at": fixed_time, "scenarios": {}}
    for scenario in ("vulnerable", "hardened"):
        modules, all_findings = {}, []
        for module in MODULES:
            path = Path(directory) / f"{module}.{scenario}.json"
            if not path.exists():
                modules[module] = {"status": "not_run", "score": None, "summary": summary([]), "findings": []}
                continue
            report = json.loads(path.read_text(encoding="utf-8-sig"))
            validate(report)
            if report["module"] != module or report["scenario"] != scenario:
                raise ValueError(f"파일명과 리포트 불일치: {path}")
            findings = report["findings"]
            modules[module] = {"status": "completed", "score": score(findings),
                               "summary": summary(findings), "findings": findings,
                               "target": report["target"], "extras": report.get("extras", {})}
            all_findings.extend(findings)
        result["scenarios"][scenario] = {"score": score(all_findings), "summary": summary(all_findings), "modules": modules}
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reports", type=Path, default=ROOT / "reports")
    parser.add_argument("--output", type=Path, default=ROOT / "web/public/data/combined.json")
    parser.add_argument("--fixed-time", default=FIXED_TIME)
    args = parser.parse_args()
    write_json(args.output, aggregate(args.reports, args.fixed_time))
    print(f"집계 완료: {args.output}")


if __name__ == "__main__":
    main()
