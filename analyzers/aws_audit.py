"""Offline AWS configuration evaluation. This module never imports boto3."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re

from analyzers.common import FIXED_TIME, Finding, Report, dumps, mask

CHECKS = [
    ("S3", "퍼블릭 액세스 차단", "high", "Block Public Access 네 항목을 모두 활성화하세요."),
    ("S3", "버킷 정책 공개 허용", "high", "공개 Principal을 제거하거나 신뢰할 수 있는 접근 조건을 지정하세요."),
    ("S3", "기본 암호화", "medium", "SSE-S3 또는 SSE-KMS 기본 암호화를 설정하세요."),
    ("S3", "버전 관리", "low", "버킷 버전 관리를 활성화하세요."),
    ("EC2", "보안 그룹 관리 포트 공개", "high", "SSH·RDP 인바운드 출발지를 관리망으로 제한하세요."),
    ("EC2", "보안 그룹 전체 포트 공개", "high", "전체 포트 공개를 제거하고 필요한 포트만 허용하세요."),
    ("EC2", "IMDSv2 강제", "high", "인스턴스 HttpTokens를 required로 설정하세요."),
    ("EC2", "EBS 볼륨 암호화", "medium", "암호화된 EBS 볼륨으로 이전하세요."),
    ("IAM", "콘솔 사용자 MFA", "high", "콘솔 사용자에게 MFA를 등록하세요."),
    ("IAM", "오래된 액세스 키", "medium", "90일을 초과한 활성 키를 교체하거나 비활성화하세요."),
    ("IAM", "관리자 와일드카드 정책", "high", "사용자·그룹·역할의 전체 관리자 권한을 최소 권한으로 줄이세요."),
    ("IAM", "root 계정 보호", "high", "root MFA를 활성화하고 root 액세스 키를 삭제하세요."),
    ("Lambda", "실행 역할 과권한", "high", "함수 실행 역할의 서비스 전체 권한을 필요한 작업·리소스로 제한하세요."),
    ("Lambda", "환경 변수 평문 시크릿", "high", "평문 자격증명을 제거하고 Secrets Manager 참조를 사용하세요."),
    ("Lambda", "Function URL 인증", "high", "Function URL 인증을 AWS_IAM으로 설정하세요."),
    ("CloudTrail", "감사 로그 활성화", "high", "다중 리전 CloudTrail 로깅을 활성화하세요."),
]
BLOCK_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def rows(value):
    return value if isinstance(value, list) else [value]


def statements(doc):
    if isinstance(doc, str):
        doc = json.loads(doc)
    return rows(doc.get("Statement", []))


def outcome(items, predicate, label):
    if not items:
        return "NA", f"{label}: 대상 없음"
    names = ("Name", "UserName", "InstanceId", "VolumeId", "GroupId", "FunctionName")
    bad = [next((str(i[k]) for k in names if k in i), "대상") for i in items if not predicate(i)]
    allowed = (*names, "PublicAccessBlockConfiguration", "Policy", "Versioning", "ServerSideEncryptionConfiguration", "IpPermissions", "MetadataOptions", "Encrypted", "CreateDate", "Status", "FunctionUrlConfig", "RolePolicies")
    values = [{k: value for k, value in item.items() if k in allowed} for item in items]
    for item, value in zip(items, values):
        if "MFADevices" in item: value["MFADeviceCount"] = len(item["MFADevices"])
        if "AccessKeyId" in item: value["AccessKeyId"] = mask(item["AccessKeyId"])
    return ("FAIL" if bad else "PASS", f"{label}: 대상 {len(items)}개, 미충족 {bad}; 실제 값=" + json.dumps(values, ensure_ascii=False, sort_keys=True))


def check_aws_01(d):
    account = d["s3"].get("AccountPublicAccessBlock", {})
    status, evidence = outcome(d["s3"]["Buckets"], lambda b: all(b.get("PublicAccessBlockConfiguration", {}).get(k) is True or account.get(k) is True for k in BLOCK_KEYS), "공개 차단 설정")
    return status, evidence + "; 계정 차단=" + json.dumps(account, sort_keys=True)


def check_aws_02(d):
    def safe(b):
        for s in statements(b.get("Policy", {})):
            principal = s.get("Principal")
            public = principal == "*" or isinstance(principal, dict) and "*" in rows(principal.get("AWS", []))
            conditions = s.get("Condition", {})
            restricted = any(k in ("aws:SourceVpce", "aws:SourceVpc", "aws:SourceIp", "aws:PrincipalOrgID", "aws:PrincipalArn") and v and "*" not in rows(v)
                             for values in conditions.values() if isinstance(values, dict) for k, v in values.items())
            if s.get("Effect") == "Allow" and public and not restricted:
                return False
        return True
    return outcome(d["s3"]["Buckets"], safe, "버킷 정책 공개 Allow")


def check_aws_03(d):
    return outcome(d["s3"]["Buckets"], lambda b: any(r.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm") in ("AES256", "aws:kms", "aws:kms:dsse") for r in b.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])), "기본 암호화")


def check_aws_04(d):
    return outcome(d["s3"]["Buckets"], lambda b: b.get("Versioning", {}).get("Status") == "Enabled", "버전 관리")


def public_permission(p):
    return any(r.get("CidrIp") == "0.0.0.0/0" for r in p.get("IpRanges", [])) or any(r.get("CidrIpv6") == "::/0" for r in p.get("Ipv6Ranges", []))


def check_aws_05(d):
    return outcome(d["ec2"]["SecurityGroups"], lambda g: not any(public_permission(p) and (str(p["IpProtocol"]) == "-1" or str(p["IpProtocol"]) in ("tcp", "6") and any(p.get("FromPort", 0) <= n <= p.get("ToPort", 65535) for n in (22, 3389))) for p in g.get("IpPermissions", [])), "공개 관리 포트")


def check_aws_06(d):
    return outcome(d["ec2"]["SecurityGroups"], lambda g: not any(public_permission(p) and (str(p["IpProtocol"]) == "-1" or p.get("FromPort") == 0 and p.get("ToPort") == 65535) for p in g.get("IpPermissions", [])), "공개 전체 포트")


def check_aws_07(d):
    instances = [i for r in d["ec2"]["Reservations"] for i in r["Instances"]]
    return outcome(instances, lambda i: i.get("MetadataOptions", {}).get("HttpTokens") == "required", "HttpTokens=required")


def check_aws_08(d):
    return outcome(d["ec2"]["Volumes"], lambda v: v.get("Encrypted") is True, "Encrypted=true")


def check_aws_09(d):
    return outcome([u for u in d["iam"]["Users"] if u.get("LoginProfile")], lambda u: bool(u.get("MFADevices")), "콘솔 MFA")


def check_aws_10(d):
    as_of = datetime.fromisoformat(d["meta"]["as_of"].replace("Z", "+00:00"))
    keys = [{**k, "Name": u["UserName"] + ":" + mask(k["AccessKeyId"])} for u in d["iam"]["Users"] for k in u.get("AccessKeys", []) if k["Status"] == "Active"]
    return outcome(keys, lambda k: 0 <= (as_of - datetime.fromisoformat(k["CreateDate"].replace("Z", "+00:00"))).total_seconds() <= 90 * 86400, "활성 키 나이 0~90일")


def iam_policies(data):
    policies = {p["Arn"]: p["PolicyDocument"] for p in data.get("Policies", [])}
    for entity in data["Users"] + data.get("Groups", []) + data.get("Roles", []):
        for p in entity.get("AttachedPolicies", []):
            if p["PolicyArn"].endswith(":policy/AdministratorAccess"):
                yield {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
            else:
                yield policies[p["PolicyArn"]]
        for p in entity.get("InlinePolicies", []):
            yield p["PolicyDocument"]


def check_aws_11(d):
    bad = [s for p in iam_policies(d["iam"]) for s in statements(p) if s.get("Effect") == "Allow" and any(a in ("*", "*:*") for a in rows(s.get("Action", []))) and "*" in rows(s.get("Resource", []))]
    return ("FAIL" if bad else "PASS", f"사용자·그룹·역할 관리자 와일드카드 Allow {len(bad)}개; Action/Resource=" + json.dumps([{k: s.get(k) for k in ('Action', 'Resource')} for s in bad], sort_keys=True))


def check_aws_12(d):
    s = d["iam"]["AccountSummary"]
    good = s["AccountMFAEnabled"] == 1 and s["AccountAccessKeysPresent"] == 0
    return ("PASS" if good else "FAIL", f"root MFA={s['AccountMFAEnabled']}, 액세스 키={s['AccountAccessKeysPresent']}")


def check_aws_13(d):
    def safe(f):
        for p in f["RolePolicies"]:
            for s in statements(p):
                if s.get("Effect") == "Allow" and "*" in rows(s.get("Resource", [])) and any(a == "*" or a.endswith(":*") for a in rows(s.get("Action", []))):
                    return False
        return True
    return outcome(d["lambda"]["Functions"], safe, "함수 실행 역할 최소 권한")


def check_aws_14(d):
    hits = []
    for f in d["lambda"]["Functions"]:
        for k, v in f.get("Environment", {}).get("Variables", {}).items():
            if re.search(r"password|secret|token|AKIA[0-9A-Z]{16}", k + " " + str(v), re.I):
                hits.append(f"{f['FunctionName']}:{k}={mask(v)}")
    if not d["lambda"]["Functions"]:
        return "NA", "함수 없음"
    return ("FAIL" if hits else "PASS", f"평문 시크릿 패턴 {len(hits)}개: {hits}")


def check_aws_15(d):
    return outcome(d["lambda"]["Functions"], lambda f: not f.get("FunctionUrlConfig") or f["FunctionUrlConfig"].get("AuthType") == "AWS_IAM", "Function URL 인증")


def check_aws_16(d):
    trails = d["cloudtrail"]["Trails"]
    good = any(t.get("IsMultiRegionTrail") is True and t.get("IsLogging") is True for t in trails)
    return ("PASS" if good else "FAIL", f"다중 리전 로깅 트레일 {sum(t.get('IsMultiRegionTrail') is True and t.get('IsLogging') is True for t in trails)}개; 실제 값=" + json.dumps([{k: t.get(k) for k in ('Name', 'IsMultiRegionTrail', 'IsLogging')} for t in trails], sort_keys=True))


def audit(directory, scenario, fixed_time=FIXED_TIME):
    directory = Path(directory)
    data, errors = {}, {}
    for name in ("s3", "ec2", "iam", "lambda", "cloudtrail", "meta"):
        try:
            data[name] = json.loads((directory / f"{name}.json").read_text(encoding="utf-8"))
            if data[name].get("Errors"):
                errors[name] = "수집 중 권한 또는 API 오류: " + str(data[name]["Errors"])
        except (OSError, ValueError) as exc:
            errors[name] = f"입력 읽기 실패: {type(exc).__name__}"
    findings = []
    for n, (service, title, severity, remediation) in enumerate(CHECKS, 1):
        try:
            if service.lower() in errors or n == 10 and "meta" in errors:
                status, evidence = "ERROR", errors.get(service.lower(), errors.get("meta"))
            else:
                status, evidence = globals()[f"check_aws_{n:02}"](data)
        except (KeyError, TypeError, ValueError) as exc:
            status, evidence = "ERROR", f"입력 구조 확인 필요: {type(exc).__name__}"
        findings.append(Finding(f"AWS-{n:02}", title, severity, status, evidence, remediation, remediation, service))
    return Report("aws", scenario, "mock:" + directory.as_posix().split("samples/")[-1], findings, fixed_time)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--scenario", choices=("vulnerable", "hardened"), required=True)
    parser.add_argument("--fixed-time", default=FIXED_TIME)
    args = parser.parse_args()
    print(dumps(audit(args.directory, args.scenario, args.fixed_time)), end="")


if __name__ == "__main__":
    main()
