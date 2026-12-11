# AGENTS.md — InfraGuard: KISA 가이드 기반 서버·네트워크·클라우드 보안 점검 자동화

이 문서는 이 저장소에서 일하는 코딩 에이전트를 위한 작업 지침이다. **작업을 시작하거나 재개할 때마다 이 파일과 `docs/PROGRESS.md`를 먼저 읽는다.**

---

## 0. 프로젝트 개요

- **목적**: 학부 4학년/취준생 수준의 보안 포트폴리오 프로젝트. 실무 취약점 진단 흐름(점검 기준 → 자동화 스크립트 → 결과 리포트 → 조치 권고)을 재현한다.
- **점검 대상(모듈)**
  1. `linux`: Linux 서버 설정 점검 (Bash)
  2. `windows`: Windows 서버 설정 점검 (PowerShell)
  3. `network`: 방화벽(iptables) 룰 + VPN(WireGuard/OpenVPN) 설정 분석 (Python)
  4. `aws`: AWS EC2·S3·IAM·Lambda·CloudTrail 설정 점검. **mock JSON만 사용** (Python)
  5. `pcap`: 패킷 캡처 기반 의심 트래픽 탐지 (Python + scapy, 마일스톤 M6)
- **결과물**: 모든 모듈은 같은 JSON 스키마로 리포트를 출력한다. 집계 스크립트가 이를 합쳐 정적 웹 대시보드(Vite + React + TypeScript)에서 시각화하고, Netlify로 배포한다.
- **시나리오**: 모든 모듈은 `vulnerable`(일부러 취약하게 만든 환경)과 `hardened`(조치 완료 환경) 두 시나리오의 결과를 만든다. 대시보드는 두 시나리오의 Before/After 비교를 보여준다.

---

## 1. 절대 규칙 (어기지 말 것)

1. **실제 AWS API를 호출하지 않는다.** 테스트와 데이터 생성은 `samples/aws/` 아래의 mock JSON만 쓴다. 실제 수집기(`collectors/aws_collect.py`)는 작성만 하고 **절대 실행하지 않는다.**
2. **외부 호스트를 스캔하거나 외부로 트래픽을 보내지 않는다.** pcap 테스트 데이터는 scapy로 로컬에서 합성해 파일로 만든다. 외부 파일 다운로드도 금지한다.
3. **점검 스크립트는 읽기 전용이다.** 시스템 설정을 바꾸는 조치(remediation) 코드는 실행하지 않는다. 조치 방법은 리포트의 `remediation` 텍스트로만 안내한다.
4. **시크릿을 커밋하지 않는다.** 샘플 데이터의 키, 비밀번호, 액세스 키는 누가 봐도 가짜인 값을 쓴다 (예: `AKIAEXAMPLEFAKEKEY01`, `FAKE_WG_PRIVATE_KEY_FOR_TEST_ONLY=`).
5. **KISA 항목 번호를 지어내지 않는다.** `kisa_ref`에는 이 문서의 항목표에 적힌 값만 쓰고, 표에 `null`로 되어 있으면 `null`로 둔다.
6. 강제 푸시(`git push --force`), 히스토리 재작성, 브랜치 삭제를 하지 않는다.
7. **사용자에게 질문하지 않는다.** 모호하면 합리적으로 결정하고 `docs/DECISIONS.md`에 한 줄로 기록한 뒤 계속 진행한다.

---

## 2. 기술 스택

| 영역 | 스택 | 비고 |
|---|---|---|
| Linux 점검 | Bash 4+ | `set -euo pipefail` 금지 (점검 실패가 스크립트 중단으로 이어지면 안 됨). JSON 출력은 `jq` 없이 직접 생성하고 문자열 escape 함수를 만든다. |
| Windows 점검 | PowerShell 5.1 이상 호환 (pwsh 7에서도 동작) | `ConvertTo-Json -Depth 6` 사용 |
| 분석기·집계 | Python 3.11+ | 표준 라이브러리 우선. 허용 의존성: `pytest`, `jsonschema`, `scapy`, `boto3`(수집기 전용, optional import) |
| 웹 | Vite + React + TypeScript + Recharts | 상태관리 라이브러리·UI 프레임워크 추가 금지. CSS는 일반 CSS 파일 사용 |
| 배포 | Netlify (정적) | `netlify.toml` 포함 |

Python 의존성은 `requirements.txt`에, 개발 의존성은 `requirements-dev.txt`에 적는다.

---

## 3. 디렉터리 구조 (이 구조를 지킨다)

```
.
├── AGENTS.md
├── README.md                    # 한국어
├── netlify.toml
├── requirements.txt
├── requirements-dev.txt
├── schemas/
│   └── report.schema.json       # 공통 리포트 JSON Schema
├── scripts/
│   ├── linux/linux_audit.sh
│   └── windows/windows_audit.ps1
├── analyzers/                   # Python 패키지 (__init__.py 포함)
│   ├── common.py                # Finding/Report 모델, 직렬화, 점수 계산
│   ├── network_audit.py         # iptables + WireGuard + OpenVPN
│   ├── aws_audit.py             # mock JSON 기반 AWS 점검
│   └── pcap_audit.py            # M6
├── collectors/
│   └── aws_collect.py           # 실제 boto3 수집기 (작성만, 실행 금지)
├── samples/
│   ├── linux/{vulnerable,hardened}/   # 파일시스템 fixture (etc/ssh/sshd_config, etc/passwd …)
│   ├── windows/{vulnerable,hardened}.facts.json
│   ├── network/{vulnerable,hardened}/ # iptables.rules, wg0.conf, server.ovpn
│   ├── aws/{vulnerable,hardened}/     # s3.json, ec2.json, iam.json, lambda.json, cloudtrail.json, meta.json
│   └── pcap/                          # 생성 스크립트 + 생성된 .pcap
├── docker/
│   ├── linux-vulnerable/Dockerfile
│   └── linux-hardened/Dockerfile
├── reports/                     # 모듈별 원본 리포트 (커밋함)
├── tools/
│   ├── run_all.py               # 전체 파이프라인 실행 진입점
│   ├── aggregate.py             # reports/*.json → web/public/data/combined.json
│   └── validate.py              # 스키마 검증
├── tests/                       # pytest
├── web/                         # Vite 프로젝트
│   └── public/data/combined.json  # 커밋함 (Netlify는 스크립트를 실행하지 않으므로)
└── docs/
    ├── PROGRESS.md
    ├── DECISIONS.md
    └── CHECKLIST.md             # 점검 항목 전체 표 (항목표에서 생성)
```

---

## 4. 공통 리포트 스키마

모든 모듈은 아래 형식의 JSON 하나를 출력한다. `schemas/report.schema.json`(JSON Schema draft 2020-12)으로 정의하고 `tools/validate.py`로 검증한다.

```json
{
  "schema_version": "1.0",
  "module": "linux | windows | network | aws | pcap",
  "scenario": "vulnerable | hardened",
  "target": "점검 대상 설명 (예: docker:linux-vulnerable, samples/aws/vulnerable)",
  "scanned_at": "2026-12-12T00:00:00Z",
  "tool_version": "0.1.0",
  "findings": [
    {
      "id": "LNX-01",
      "kisa_ref": "U-01",
      "title": "root 계정 원격 접속 제한",
      "category": "계정 관리",
      "severity": "high | medium | low",
      "status": "PASS | FAIL | NA | MANUAL | ERROR",
      "evidence": "PermitRootLogin yes (/etc/ssh/sshd_config:32)",
      "expected": "PermitRootLogin no",
      "remediation": "sshd_config에서 PermitRootLogin no로 설정 후 sshd 재시작",
      "references": ["https://..."]
    }
  ]
}
```

- 상태 의미: `PASS` 양호, `FAIL` 취약, `NA` 해당 없음, `MANUAL` 수동 확인 필요, `ERROR` 점검 실패(권한 부족 등. 이유를 evidence에 적는다).
- `evidence`에는 판단 근거가 된 실제 값을 적는다. 시크릿 값이 있으면 앞 4자만 남기고 마스킹한다.
- 결정적(deterministic) 출력: 테스트와 커밋용 리포트를 만들 때는 `--fixed-time 2026-12-12T00:00:00Z` 같은 옵션으로 `scanned_at`을 고정해서 재실행해도 diff가 생기지 않게 한다.

### 점수 계산 (`analyzers/common.py`)

- 가중치: high 3, medium 2, low 1
- `score = round(100 × Σ(PASS 가중치) / Σ(PASS+FAIL 가중치))`. NA·MANUAL·ERROR는 분모에서 제외한다. 분모가 0이면 `null`.
- 모듈별 점수와 시나리오별 전체 점수를 계산한다.

### 집계 결과 (`web/public/data/combined.json`)

```json
{
  "generated_at": "...",
  "scenarios": {
    "vulnerable": { "score": 23, "modules": { "linux": { "score": 10, "summary": {"PASS":1,"FAIL":12,"NA":0,"MANUAL":1,"ERROR":0}, "findings": [] } } },
    "hardened":   { "score": 96, "modules": {} }
  }
}
```

---

## 5. 점검 항목표

`kisa_ref`는 「주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드」 2026년판 기준이다. 번호를 확인한 항목만 적었고, 나머지는 `null`로 둔다(규칙 5).

### 5.1 Linux (`scripts/linux/linux_audit.sh`)

실행: `linux_audit.sh [--root DIR] [--scenario NAME] [--fixed-time TS]`. 결과 JSON은 stdout으로 출력한다.
- `--root DIR`: 파일 기반 점검을 `DIR` 아래의 경로로 수행한다(fixture 모드). 프로세스나 포트를 봐야 하는 점검은 fixture 모드에서 설정 파일만 보고 판단하고, 판단할 수 없으면 `NA`로 둔다.
- 파일 권한 fixture: git은 600/400 같은 권한을 보존하지 않는다. 그래서 테스트는 fixture를 임시 디렉터리로 복사한 뒤 `samples/linux/<scenario>/permissions.txt`(형식: `mode path`)에 따라 chmod한다. `tools/run_all.py`도 같은 방식을 쓴다.

| ID | kisa_ref | 항목 | 심각도 | 판단 기준 (양호 조건) |
|---|---|---|---|---|
| LNX-01 | U-01 | root 계정 원격 접속 제한 | high | sshd_config `PermitRootLogin no` (주석·대소문자 처리, 마지막 유효값 기준) |
| LNX-02 | U-02 | 비밀번호 관리 정책 설정 | high | pwquality `minlen>=8`과 문자 종류 조건(credit 또는 minclass>=3), login.defs `PASS_MAX_DAYS<=90` |
| LNX-03 | U-03 | 계정 잠금 임계값 설정 | high | pam_faillock 또는 pam_tally2 `deny<=10` |
| LNX-04 | U-04 | 비밀번호 파일 보호 | high | /etc/passwd 두 번째 필드가 모두 `x`이고 /etc/shadow가 존재 |
| LNX-05 | U-05 | root 이외의 UID '0' 금지 | high | root 외에 UID 0인 계정이 없음 |
| LNX-06 | null | /etc/passwd 소유자 및 권한 | high | 소유자 root, 권한 644 이하 |
| LNX-07 | null | /etc/shadow 소유자 및 권한 | high | 소유자 root, 권한 400 이하 (640 root:shadow는 FAIL로 판정하되 evidence에 배포판 기본값이라고 명시) |
| LNX-08 | null | world writable 파일 점검 | high | /etc, /usr, /var 아래에 sticky bit 디렉터리를 뺀 world writable 파일이 없음 (`/proc`, `/sys`, `/dev` 제외) |
| LNX-09 | null | 불필요한 SUID/SGID 파일 | medium | 허용 목록(passwd, su, sudo, mount, umount, chsh, chfn, newgrp, gpasswd, ping 등) 밖의 SUID/SGID 파일이 없음 |
| LNX-10 | null | su 명령 사용 제한 | medium | /etc/pam.d/su에 `pam_wheel.so` 활성화 |
| LNX-11 | null | SSH 보안 설정 | medium | `PasswordAuthentication no` 또는 `MaxAuthTries<=5`, `PermitEmptyPasswords no`, `X11Forwarding no` (evidence에 항목별 결과) |
| LNX-12 | null | 평문 원격 서비스 비활성화 | high | telnet, ftp(vsftpd), rsh, rlogin 패키지·서비스 설정·리스닝 포트(23, 21, 512–514)가 없음 |
| LNX-13 | null | 세션 타임아웃 설정 | low | /etc/profile 또는 /etc/profile.d/*에 `TMOUT<=600` 설정과 readonly/export |
| LNX-14 | null | cron 파일 권한 | medium | /etc/crontab, /etc/cron.* 소유자 root, other 쓰기 권한 없음 |
| LNX-15 | null | 로그 설정 | low | rsyslog/syslog-ng 설정에 auth/authpriv 로그 경로가 정의됨 |

Docker:
- `docker/linux-vulnerable`: Ubuntu 24.04 기반. openssh-server를 설치하고 위 항목 대부분이 FAIL이 되도록 설정한다(PermitRootLogin yes, UID 0 백도어 계정, /etc/shadow 644, world writable 파일, 허용 목록 밖 SUID 바이너리 사본, telnetd 설치 등).
- `docker/linux-hardened`: 같은 베이스에 모든 항목이 PASS(또는 컨테이너 특성상 NA)가 되도록 설정한다.
- 실행: `docker run --rm -v "$PWD/scripts/linux:/audit:ro" <image> bash /audit/linux_audit.sh --scenario <name>`
- Docker가 없으면 `tools/run_all.py`가 fixture 모드(`--root samples/linux/<scenario>`)로 대체 실행하고, `target`에 `fixture:`를 붙여 표시한다.

### 5.2 Windows (`scripts/windows/windows_audit.ps1`)

구조: **수집(Collect)과 판정(Evaluate)을 분리한다.**
- `-Mode Live` (기본값): 로컬 시스템에서 사실(facts)을 읽기 전용으로 수집해 판정한다. 관리자 권한이 필요한 항목은 권한이 없으면 `ERROR`와 함께 "관리자 권한 필요"라고 적는다.
- `-Mode Facts -FactsFile <path>`: 수집 없이 facts JSON으로 판정만 한다. 테스트와 데이터 생성에 쓴다.
- facts 형식을 `samples/windows/facts.example.md`에 문서화한다. 수집에는 `Get-LocalUser`, `net accounts`, `secedit /export`(임시 파일, 끝나면 삭제), `Get-SmbShare`, `Get-NetFirewallProfile`, 레지스트리, `Get-Service`, `auditpol /get` 등을 쓴다.

| ID | kisa_ref | 항목 | 심각도 | 판단 기준 |
|---|---|---|---|---|
| WIN-01 | null | Administrator 계정 이름 변경 | high | 내장 관리자 계정(SID 끝 -500)의 이름이 Administrator가 아님 |
| WIN-02 | null | Guest 계정 비활성화 | high | Guest(SID -501) Enabled=false |
| WIN-03 | null | 계정 잠금 임계값 | high | 1 이상 5 이하 |
| WIN-04 | null | 비밀번호 최소 길이 | high | 8 이상 |
| WIN-05 | null | 비밀번호 최대 사용 기간 | medium | 1 이상 90 이하 |
| WIN-06 | null | 해독 가능한 암호화로 암호 저장 안 함 | high | ClearTextPassword = 0 |
| WIN-07 | null | 하드디스크 기본 공유 제거 | high | C$ 같은 드라이브 기본 공유가 없거나 AutoShareServer/AutoShareWks = 0 (IPC$ 제외) |
| WIN-08 | null | Windows 방화벽 활성화 | high | Domain/Private/Public 프로필 모두 Enabled |
| WIN-09 | null | RDP 네트워크 수준 인증(NLA) | medium | RDP 비활성화 또는 UserAuthentication = 1 |
| WIN-10 | null | SMBv1 비활성화 | high | SMB1 기능 또는 서버 설정 비활성화 |
| WIN-11 | null | 원격 레지스트리 서비스 중지 | medium | RemoteRegistry 서비스가 Stopped이고 Disabled 또는 Manual |
| WIN-12 | null | 로그온 이벤트 감사 정책 | medium | Logon/Logoff 하위 범주 감사(성공·실패) 설정 |

테스트: `pwsh`가 있으면 pytest에서 facts 모드로 실행해 결과를 검증하고, 없으면 `pytest.skip`한다. 커밋되는 Windows 리포트는 facts 모드로 생성한다.

### 5.3 Network (`analyzers/network_audit.py`)

입력: `samples/network/<scenario>/`의 `iptables.rules`(`iptables-save` 형식), `wg0.conf`, `server.ovpn`. 파일이 없으면 관련 항목은 `NA`로 둔다.
iptables 파서는 `*filter` 테이블의 `:CHAIN POLICY`와 `-A` 룰에서 `-s -d -p --dport --dports(multiport) -i -j`를 해석한다. 해석할 수 없는 옵션은 무시하고 evidence에 기록한다.

| ID | 항목 | 심각도 | 판단 기준 |
|---|---|---|---|
| NET-01 | 방화벽 INPUT 기본 정책 | high | INPUT 정책이 DROP 또는 REJECT이거나, 체인 마지막 룰이 모두 거부 |
| NET-02 | 관리 포트 전체 공개 | high | 22, 3389, 5985, 5986을 출발지 0.0.0.0/0(또는 미지정)에서 ACCEPT하는 룰이 없음 |
| NET-03 | any-any 허용 룰 | high | 출발지·목적지·프로토콜·포트 제한 없이 ACCEPT하는 룰이 없음 (`-i lo` 룰과 ESTABLISHED,RELATED 룰은 제외) |
| NET-04 | DB 포트 외부 노출 | high | 3306, 5432, 1433, 27017, 6379를 0.0.0.0/0에서 허용하지 않음 |
| NET-05 | 섀도잉(무효) 룰 | medium | 앞선 룰이 뒤 룰의 조건을 완전히 포함하면서 target이 다른 경우가 없음 (같은 체인 내 단순 포함관계만 판정) |
| NET-06 | 거부 트래픽 로깅 | low | LOG target 룰이 존재 |
| NET-07 | WireGuard AllowedIPs 과다 허용 | medium | 서버 측 [Peer]의 AllowedIPs에 0.0.0.0/0 또는 ::/0이 없음 |
| NET-08 | WireGuard PresharedKey 사용 | low | 모든 [Peer]에 PresharedKey가 있음 |
| NET-09 | OpenVPN 암호 알고리즘 | high | `cipher`/`data-ciphers`에 BF-CBC, DES, RC4 같은 취약 알고리즘이 없고 `auth`가 SHA1/MD5가 아님 |
| NET-10 | OpenVPN TLS 보호 | medium | `tls-crypt` 또는 `tls-auth` 사용, `tls-version-min 1.2` 이상 |

### 5.4 AWS (`analyzers/aws_audit.py`)

입력: `samples/aws/<scenario>/*.json`. boto3 응답 구조를 흉내 낸 mock이다. 파일 형식은 `collectors/aws_collect.py`의 출력 형식과 같아야 하고, `samples/aws/FORMAT.md`에 문서화한다.
- `meta.json`에 `{"as_of": "2026-12-12T00:00:00Z", "account_alias": "demo-account"}`를 넣는다. 날짜 계산은 현재 시각이 아니라 `as_of`를 기준으로 해서 결정적으로 만든다.
- `collectors/aws_collect.py`: boto3로 같은 형식의 파일을 수집하는 스크립트. `boto3`는 함수 안에서 import한다. README에 "읽기 전용 권한(SecurityAudit 관리형 정책)으로 실행"이라고 안내한다. **에이전트는 실행하지 않는다.**

| ID | 서비스 | 항목 | 심각도 | 판단 기준 |
|---|---|---|---|---|
| AWS-01 | S3 | 퍼블릭 액세스 차단 | high | 버킷(또는 계정) Block Public Access 4개 설정이 모두 true |
| AWS-02 | S3 | 버킷 정책 공개 허용 | high | `Principal: "*"`인 Allow 문이 조건(`aws:SourceVpce`, `aws:SourceIp` 등) 없이 존재하지 않음 |
| AWS-03 | S3 | 기본 암호화 | medium | SSE-S3 또는 SSE-KMS 설정 |
| AWS-04 | S3 | 버전 관리 | low | Versioning Enabled |
| AWS-05 | EC2 | 보안 그룹 관리 포트 공개 | high | 22/3389 인바운드가 0.0.0.0/0 또는 ::/0에 열려 있지 않음 |
| AWS-06 | EC2 | 보안 그룹 전체 포트 공개 | high | IpProtocol -1 또는 0-65535 범위가 0.0.0.0/0에 열려 있지 않음 |
| AWS-07 | EC2 | IMDSv2 강제 | high | 모든 인스턴스가 `MetadataOptions.HttpTokens == "required"` |
| AWS-08 | EC2 | EBS 볼륨 암호화 | medium | 모든 볼륨이 Encrypted |
| AWS-09 | IAM | 콘솔 사용자 MFA | high | LoginProfile이 있는 사용자 모두 MFA 디바이스 보유 |
| AWS-10 | IAM | 오래된 액세스 키 | medium | Active 키 중 as_of 기준 90일을 넘긴 키가 없음 |
| AWS-11 | IAM | 관리자 와일드카드 정책 | high | 사용자·그룹·역할에 연결된 정책에 `Action:"*"`와 `Resource:"*"`를 함께 가진 Allow 문이 없음 (AdministratorAccess 연결 포함) |
| AWS-12 | IAM | root 계정 보호 | high | AccountSummary `AccountMFAEnabled == 1`이고 `AccountAccessKeysPresent == 0` |
| AWS-13 | Lambda | 실행 역할 과권한 | high | 함수 실행 역할 정책에 `*:*` 또는 서비스 전체 와일드카드(`s3:*` + `Resource:*` 등)가 없음 |
| AWS-14 | Lambda | 환경 변수 평문 시크릿 | high | 환경 변수 키·값에 시크릿 패턴(`AKIA[0-9A-Z]{16}`, password, secret, token 등)이 없음. evidence는 마스킹 |
| AWS-15 | Lambda | Function URL 인증 | high | Function URL이 없거나 `AuthType == "AWS_IAM"` |
| AWS-16 | CloudTrail | 감사 로그 활성화 | high | `IsMultiRegionTrail == true`이고 `IsLogging == true`인 트레일이 1개 이상 |

vulnerable 시나리오는 각 항목이 최소 하나씩 FAIL하도록, hardened 시나리오는 모두 PASS하도록 mock을 구성한다.

### 5.5 PCAP (`analyzers/pcap_audit.py`) — M6

- `samples/pcap/generate.py`: scapy로 로컬에서 두 개의 pcap을 합성한다. `vulnerable.pcap`에는 포트 스캔, SSH 무차별 대입, 평문 프로토콜, DNS 터널링 의심 트래픽을 넣고, `hardened.pcap`에는 정상 트래픽만 넣는다. 사설 IP(10.0.0.0/8, 192.168.0.0/16)만 사용한다.

| ID | 항목 | 심각도 | 판단 기준 (FAIL 조건) |
|---|---|---|---|
| PCP-01 | 포트 스캔 | high | 단일 출발지가 60초 안에 같은 목적지의 서로 다른 포트 20개 이상에 SYN 전송 |
| PCP-02 | SSH 무차별 대입 | high | 단일 출발지가 60초 안에 같은 목적지의 22번 포트로 새 연결 10개 이상 |
| PCP-03 | 평문 자격증명 | high | FTP `USER`/`PASS`, Telnet(23) 페이로드, HTTP `Authorization: Basic` 발견 (evidence 마스킹) |
| PCP-04 | DNS 터널링 의심 | medium | 질의 이름 레이블 길이 40자 이상이거나 Shannon 엔트로피 4.0 이상인 질의가 일정 수 이상 |
| PCP-05 | 평문 프로토콜 사용 | low | 21, 23, 80번 포트 트래픽 존재 |

추가로 pcap 리포트에 대시보드용 `extras` 필드(선택)를 넣을 수 있다: 출발지 IP별 패킷 수 상위 10개, 시간대별 패킷 수. 스키마에서 `extras`는 optional object로 허용한다.

---

## 6. 대시보드 (`web/`)

- 한국어 UI. `public/data/combined.json`을 fetch해서 렌더링한다.
- 화면 구성:
  1. **헤더**: 프로젝트명, 시나리오 토글(취약 환경 / 조치 후 환경), 생성 시각
  2. **요약 카드**: 전체 점수, 상태별 개수(양호·취약·수동·N/A·오류), 고위험 취약 개수
  3. **차트**: 모듈별 점수 막대(두 시나리오 비교), 심각도별 취약 분포, 서비스별 AWS 결과
  4. **점검 결과 표**: 모듈·상태·심각도 필터, 텍스트 검색, 정렬. 행을 클릭하면 상세 패널(근거, 기대값, 조치 방법, KISA 항목, 참고 링크)을 연다.
  5. **pcap 섹션** (데이터가 있을 때만): 출발지 상위 IP 막대, 시간대별 트래픽 라인
  6. **푸터**: "모든 데이터는 실습용 샘플/격리 환경에서 생성됨" 면책 문구, GitHub 링크
- 상태 색상은 색만으로 구분하지 말고 텍스트 라벨을 함께 표시한다. 다크모드는 `prefers-color-scheme`로 지원한다.
- 모바일 폭(375px)에서도 표가 깨지지 않게 가로 스크롤을 넣는다.
- `npm run build`가 경고 없이 통과해야 한다. `npm run lint`(ESLint 기본 설정)와 `tsc --noEmit`도 통과해야 한다.

`netlify.toml`:
```toml
[build]
  base = "web"
  command = "npm ci && npm run build"
  publish = "dist"

[build.environment]
  NODE_VERSION = "20"
```

---

## 7. 파이프라인

`python tools/run_all.py [--skip-docker] [--skip-windows]`:
1. Linux: Docker가 있으면 두 이미지를 빌드해서 실행하고, 없으면 fixture 모드로 실행한다 → `reports/linux.<scenario>.json`
2. Windows: facts 모드로 실행한다(`pwsh` 또는 `powershell`이 없으면 건너뛰고 기존 리포트를 유지) → `reports/windows.<scenario>.json`
3. Network, AWS, PCAP 분석기 실행 → `reports/<module>.<scenario>.json`
4. `tools/validate.py`로 모든 리포트 검증
5. `tools/aggregate.py` → `web/public/data/combined.json`

모든 커밋 리포트는 `--fixed-time 2026-12-12T00:00:00Z`로 생성한다. `aggregate.py`는 일부 모듈 리포트가 없어도 실패하지 않고, 없는 모듈은 `"status": "not_run"`으로 표시한다.

---

## 8. 마일스톤

순서대로 진행한다. 각 마일스톤이 끝나면 **(1) 완료 기준을 확인하고 (2) `docs/PROGRESS.md`를 갱신하고 (3) 커밋한다.** 원격 저장소가 설정되어 있으면 push한다(실패하면 기록만 하고 계속 진행).

| # | 내용 | 완료 기준 | 커밋 메시지 예시 |
|---|---|---|---|
| M0 | 저장소 골격: 디렉터리 구조, `.gitignore`(node_modules, dist, __pycache__, .venv, *.pcap은 samples/pcap 안의 것만 예외), requirements, `docs/PROGRESS.md`, `docs/DECISIONS.md`, 공통 스키마, `analyzers/common.py`, `tools/validate.py`, `tools/aggregate.py` | `pytest`로 common·aggregate 단위 테스트 통과 | `chore: scaffold project structure and report schema` |
| M1 | AWS 모듈 + mock 데이터 + `collectors/aws_collect.py` + FORMAT.md | vulnerable에서 AWS-01~16 모두 FAIL, hardened에서 모두 PASS. 테스트 통과 | `feat(aws): add mock-based AWS security checks` |
| M2 | Network 모듈 + 샘플 설정 | vulnerable에서 NET 항목 모두 FAIL, hardened에서 모두 PASS. 파서 단위 테스트 포함 | `feat(network): add iptables and VPN config analyzer` |
| M3 | Linux 스크립트 + fixture + permissions.txt + Dockerfile 2종 | fixture 모드로 vulnerable 대부분 FAIL, hardened 대부분 PASS/NA. 출력 JSON 스키마 검증 통과. 가능하면 `bash -n`과 shellcheck(설치되어 있을 때) 통과 | `feat(linux): add KISA-based Linux audit script` |
| M4 | Windows 스크립트 + facts fixture + facts 형식 문서 | pwsh가 있으면 facts 모드 출력이 스키마 검증을 통과하고, vulnerable은 대부분 FAIL, hardened는 대부분 PASS. pwsh가 없으면 스크립트와 fixture까지만 완성하고 Windows 리포트는 만들지 않는다(다른 방법으로 리포트를 흉내 내지 말 것). 이 경우 DECISIONS에 기록하고, 대시보드는 해당 모듈을 "미실행"으로 표시한다 | `feat(windows): add PowerShell audit script with facts mode` |
| M5 | `tools/run_all.py` 전체 파이프라인 + `web/` 대시보드 + `netlify.toml` | `run_all.py` 성공, `combined.json` 생성, `npm run build`/`lint`/`tsc` 통과 | `feat(web): add dashboard and pipeline` |
| M6 | PCAP 모듈 + 합성 pcap + 대시보드 pcap 섹션 | vulnerable.pcap에서 PCP-01~05 FAIL, hardened.pcap에서 PASS. 빌드 통과 | `feat(pcap): add packet capture threat detection` |
| M7 | 마무리: README(한국어), `docs/CHECKLIST.md`, GitHub Actions CI(pytest + web build), 최종 점검 | 아래 "최종 점검" 모두 통과 | `docs: add README, checklist and CI` |

### README.md 필수 구성 (한국어)

1. 한 줄 소개와 배포 링크 자리(`https://<your-site>.netlify.app`), 스크린샷 자리(`docs/screenshot.png`)
2. 프로젝트 배경: 실무 진단 흐름 재현, KISA 가이드 참고
3. 아키텍처 (Mermaid 다이어그램: 스크립트 → JSON → aggregate → 대시보드 → Netlify)
4. 점검 항목 요약표 (모듈별 개수와 대표 항목) + `docs/CHECKLIST.md` 링크
5. 실행 방법 (Python 가상환경, Docker 유무, Windows 실기 점검 방법, 대시보드 로컬 실행, Netlify 배포)
6. 실제 AWS 계정 점검 방법 (`collectors/aws_collect.py`, SecurityAudit 읽기 전용 정책, 비용과 주의사항)
7. 취약 → 조치 Before/After 결과 요약 (점수 표)
8. 한계와 향후 계획 (예: KISA 전체 항목 확장, Ansible 기반 자동 조치, 실시간 수집, Azure/GCP)
9. 면책: 허가받은 시스템에서만 사용, 교육 목적

### 최종 점검 (M7 완료 기준)

- [ ] `pytest` 전체 통과
- [ ] `python tools/run_all.py --skip-docker` 성공, 모든 리포트 스키마 검증 통과
- [ ] `cd web && npm ci && npm run build && npm run lint && npx tsc --noEmit` 통과
- [ ] 저장소에 실제 시크릿처럼 보이는 문자열이 없음 (`AKIA[0-9A-Z]{16}` 검색 결과가 모두 `EXAMPLE`/`FAKE`를 포함)
- [ ] `web/public/data/combined.json` 커밋됨
- [ ] README의 실행 명령을 그대로 따라 했을 때 동작
- [ ] `docs/PROGRESS.md`의 모든 마일스톤에 체크

---

## 9. 작업 방식

- **재개 절차**: 세션이 끊겼다가 다시 시작하면 `docs/PROGRESS.md`의 마지막 완료 마일스톤과 "다음 할 일"을 읽고, `git status`와 `git log -5`로 상태를 확인한 뒤 이어서 진행한다. 이미 끝난 마일스톤을 다시 만들지 않는다.
- `docs/PROGRESS.md` 형식: 마일스톤 체크리스트, 마일스톤마다 한두 줄 요약, "다음 할 일", "알려진 이슈".
- 테스트는 모듈 하나를 구현할 때마다 함께 작성하고 바로 실행한다. 실패하면 고친 뒤 다음으로 넘어간다.
- 같은 오류로 3번 넘게 막히면 범위를 줄인다. 해당 항목은 `MANUAL` 처리하고 DECISIONS와 PROGRESS에 기록한 뒤 다음으로 넘어간다. 전체 진행을 멈추지 않는다.
- 코드 주석과 식별자는 영어, 사용자에게 보이는 텍스트(title, remediation, README, UI)는 한국어로 쓴다.
- 함수는 작게 나누고, 점검 하나를 함수 하나로 구현한다(`check_lnx_01`, `check_aws_07` …). 점검 메타데이터(ID, 제목, 심각도, kisa_ref, remediation)는 코드 상단의 테이블(dict/배열) 하나에 모은다.