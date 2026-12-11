"""Shared deterministic report models and weighted scoring."""
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import re

FIXED_TIME = "2026-12-12T00:00:00Z"
MODULES = ("linux", "windows", "network", "aws", "pcap")
STATUSES = ("PASS", "FAIL", "NA", "MANUAL", "ERROR")
WEIGHTS = {"high": 3, "medium": 2, "low": 1}


def mask(value):
    return str(value)[:4] + "****"


def redact(text):
    return re.sub(r"AKIA[0-9A-Z]{16}", lambda m: mask(m[0]), str(text))


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    status: str
    evidence: str
    expected: str
    remediation: str
    category: str
    kisa_ref: str | None = None
    references: list[str] = field(default_factory=list)

    def __post_init__(self):
        if self.status not in STATUSES or self.severity not in WEIGHTS:
            raise ValueError("잘못된 상태 또는 심각도")


@dataclass
class Report:
    module: str
    scenario: str
    target: str
    findings: list[Finding]
    scanned_at: str = FIXED_TIME
    schema_version: str = "1.0"
    tool_version: str = "0.1.0"
    extras: dict = field(default_factory=dict)


def score(findings):
    rows = [asdict(f) if isinstance(f, Finding) else f for f in findings]
    denominator = sum(WEIGHTS[f["severity"]] for f in rows if f["status"] in ("PASS", "FAIL"))
    numerator = sum(WEIGHTS[f["severity"]] for f in rows if f["status"] == "PASS")
    return round(100 * numerator / denominator) if denominator else None


def summary(findings):
    counts = Counter(f["status"] if isinstance(f, dict) else f.status for f in findings)
    return {s: counts[s] for s in STATUSES}


def dumps(value):
    return json.dumps(asdict(value) if hasattr(value, "__dataclass_fields__") else value,
                      ensure_ascii=False, indent=2) + "\n"


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(value), encoding="utf-8", newline="\n")


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
