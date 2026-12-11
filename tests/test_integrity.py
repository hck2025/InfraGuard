import re
from tools.check_secrets import suspicious
from tools.generate_checklist import ROOT, generate


def test_checklist_is_complete_and_current():
    expected = {f"{prefix}-{n:02}" for prefix, size in (("LNX", 15), ("WIN", 12), ("NET", 10), ("AWS", 16), ("PCP", 5)) for n in range(1, size + 1)}
    text = generate()
    assert set(re.findall(r"\| ((?:LNX|WIN|NET|AWS|PCP)-\d{2}) \|", text)) == expected
    assert (ROOT / "docs/CHECKLIST.md").read_text(encoding="utf-8") == text


def test_fake_credentials_are_explicit():
    assert not suspicious("AKIAEXAMPLEFAKEKEY01")
    assert suspicious("AKIA" + "Z" * 16)
    assert suspicious("-----BEGIN " + "PRIVATE KEY-----")
