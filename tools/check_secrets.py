"""Check tracked text without printing potentially sensitive values."""
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
AWS_KEY = re.compile(r"AKIA[0-9A-Z]{16}")
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")


def suspicious(text):
    return any("EXAMPLE" not in key and "FAKE" not in key for key in AWS_KEY.findall(text)) or bool(PRIVATE_KEY.search(text))


def main():
    paths = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode("utf-8").split("\0")
    bad, examples = [], 0
    for name in filter(None, paths):
        path = ROOT / name
        if not path.is_file() or path.suffix in (".pcap", ".png"): continue
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        examples += len(AWS_KEY.findall(text))
        if suspicious(text): bad.append(name)
    if bad: raise SystemExit("시크릿 후보 파일: " + ", ".join(bad))
    print(f"시크릿 점검 통과: AKIA 형식 {examples}개 모두 EXAMPLE/FAKE")


if __name__ == "__main__":
    main()
