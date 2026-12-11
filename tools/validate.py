"""Validate reports against the bundled draft 2020-12 schema, without network access."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def validate(report):
    from jsonschema import Draft202012Validator, FormatChecker
    schema = json.loads((ROOT / "schemas/report.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(report)
    ids = [f["id"] for f in report["findings"]]
    if len(ids) != len(set(ids)):
        raise ValueError("중복 finding ID")
    prefix = {"linux": "LNX", "windows": "WIN", "network": "NET", "aws": "AWS", "pcap": "PCP"}[report["module"]]
    for finding in report["findings"]:
        if not finding["id"].startswith(prefix + "-"):
            raise ValueError("모듈과 ID 불일치")
        expected = {f"LNX-{n:02}": f"U-{n:02}" for n in range(1, 6)}.get(finding["id"])
        if finding["kisa_ref"] != expected:
            raise ValueError("허용되지 않은 KISA 참조")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("paths", nargs="*", type=Path)
    args = parser.parse_args()
    paths = args.paths or sorted((ROOT / "reports").glob("*.json"))
    if not paths:
        parser.error("검증할 리포트가 없습니다")
    for path in paths:
        validate(json.loads(path.read_text(encoding="utf-8-sig")))
        print(f"검증 통과: {path.name}")


if __name__ == "__main__":
    main()
