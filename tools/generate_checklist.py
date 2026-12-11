"""Generate the complete checklist from the agreed repository criteria."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def generate():
    source = (ROOT / "docs/AGENTS.md").read_text(encoding="utf-8")
    section = source.split("## 5. 점검 항목표", 1)[1].split("## 6. 대시보드", 1)[0]
    output = ["# 전체 점검 항목", "", "`docs/AGENTS.md`의 항목표에서 생성한 58개 기준이다. 실행: `python tools/generate_checklist.py`.", "", "KISA 번호는 Linux 첫 5개만 매핑하며 나머지는 null이다. Network/AWS/PCAP은 자체 점검 항목이며 공식 KISA 번호를 주장하지 않는다.", "", "PASS 양호 · FAIL 취약 · NA 해당 없음 · MANUAL 수동 확인 · ERROR 점검 실패. 점수는 high 3, medium 2, low 1로 PASS/(PASS+FAIL)를 가중 계산한다.", ""]
    for line in section.splitlines():
        if line.startswith("### 5."): output += [line.replace("###", "##", 1), ""]
        elif line.startswith("|"): output.append(line)
        elif output and output[-1].startswith("|"): output.append("")
    return "\n".join(output).rstrip() + "\n"


if __name__ == "__main__":
    (ROOT / "docs/CHECKLIST.md").write_text(generate(), encoding="utf-8", newline="\n")
    print("58개 점검 기준 생성 완료")
