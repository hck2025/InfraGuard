# InfraGuard

KISA 가이드를 참고해 서버·네트워크·클라우드 설정과 패킷을 점검하고 **취약 환경 → 조치 후 환경**을 비교하는 읽기 전용 보안 점검 포트폴리오입니다.

배포 링크 자리: `https://<your-site>.netlify.app` · [GitHub](https://github.com/hck2025/InfraGuard)

스크린샷 자리: `docs/screenshot.png` (화면 확인 후 추가). 이 환경의 브라우저 연결 장애로 캡처는 포함하지 않았습니다.

## 배경과 아키텍처

실무의 **점검 기준 → 자동 점검 → 근거 수집 → 리포트 → 조치 권고** 흐름을 재현합니다. 학부 4학년·취업 준비 수준에서 격리 fixture와 mock으로 재현할 수 있도록 구성했습니다.

「주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드」를 참고합니다. 공식 번호는 저장소 지침에서 확인한 Linux U-01~U-05만 매핑하고 다른 항목은 `null`로 둡니다. KISA 가이드 전체의 자동화나 보안 적합성 인증을 의미하지 않습니다.

```mermaid
flowchart LR
    L[Linux Bash / fixture] --> J[공통 JSON 리포트]
    W[Windows PowerShell / facts] --> J
    N[iptables / VPN 파일] --> J
    A[AWS mock JSON] --> J
    P[로컬 scapy 합성 PCAP] --> J
    J --> V[JSON Schema 검증]
    V --> G[aggregate.py]
    G --> C[combined.json]
    C --> R[React + TypeScript + Recharts]
    R --> D[Netlify 정적 배포]
```

`scripts/`는 읽기 전용 OS 점검, `analyzers/`는 오프라인 분석, `reports/`는 원본 결과입니다. AWS 수집기는 파이프라인·테스트·CI에서 실행하지 않습니다.

## 점검 범위

| 모듈 | 항목 수 | 대표 항목 | 입력 |
|---|---:|---|---|
| Linux | 15 | SSH, UID 0, 파일 권한, PAM, cron | fixture / 로컬 서버 |
| Windows | 12 | 계정, 방화벽, NLA, SMBv1, 감사 | facts JSON / Live 수집 |
| Network | 10 | INPUT 정책, 공개 포트, 섀도잉, VPN | iptables-save / VPN 설정 |
| AWS | 16 | S3, EC2, IAM, Lambda, CloudTrail | mock JSON |
| PCAP | 5 | 스캔, SSH 연결 폭증, 평문, DNS 의심 | 로컬 합성 PCAP |
| **전체** | **58** | | |

상세 기준: [전체 점검 항목표](docs/CHECKLIST.md). 입력 형식: [AWS](samples/aws/FORMAT.md), [Windows facts](samples/windows/facts.example.md).

상태는 PASS 양호 / FAIL 취약 / NA 해당 없음 / MANUAL 수동 / ERROR 점검 실패입니다. 점수는 high=3, medium=2, low=1로 가중하여 `round(100 × PASS / (PASS+FAIL))`을 계산합니다. 다른 상태는 분모에서 제외하고 평가할 항목이 없으면 `null`입니다. 전체 점수는 모듈 점수 평균이 아닌 전체 항목의 가중 합계입니다.

## 실행 방법

필요 환경: Python 3.11+, Bash 4+, Node.js 20.10+, PowerShell 5.1+ 또는 pwsh 7. Windows의 Linux fixture 점검에는 WSL Ubuntu가 필요합니다. macOS는 기본 Bash 3 대신 Bash 4 이상을 사용하세요.

### 가상환경

PowerShell:

```powershell
python -m venv --system-site-packages .venv
.\.venv\Scripts\Activate.ps1
```

Linux:

```bash
python3 -m venv --system-site-packages .venv
source .venv/bin/activate
```

이미 의존성이 설치되어 있다면 다음 단계로 진행합니다. 외부 다운로드가 금지된 환경에서는 로컬 wheel을 준비한 후 설치합니다.

```bash
python -m pip install --no-index --find-links /path/to/local/wheels -r requirements-dev.txt
```

의존성은 jsonschema, scapy, pytest와 전이 의존성입니다. 별도로 패키지 다운로드가 허용된 사용자 환경에서는 `python -m pip install -r requirements-dev.txt`를 사용할 수 있습니다. 이번 작업에서는 로컬 설치본·캐시만 사용했습니다.

### 전체 파이프라인

```bash
python samples/pcap/generate.py --backend scapy
python tools/run_all.py --skip-docker
python tools/validate.py
python -m pytest -q
python tools/check_secrets.py
```

커밋용 시간은 `2026-12-12T00:00:00Z`로 고정되며 `--fixed-time`으로 바꿀 수 있습니다. PCAP은 사설 IP 프레임을 파일로만 기록하고 패킷을 보내지 않습니다. scapy의 libpcap/Npcap 미설치 경고는 오프라인 파일 처리에 영향을 주지 않습니다.

Linux fixture는 임시 디렉터리로 복사하고 `permissions.txt` 권한을 적용한 후 삭제합니다. Windows에서는 WSL Ubuntu의 root 사용자로 해당 임시 fixture만 처리합니다. Linux 일반 사용자는 `sudo -n bash` 권한이 필요합니다. 저장소 fixture와 호스트 설정은 변경하지 않습니다.

```bash
python tools/run_all.py --skip-docker --skip-windows
```

Windows를 건너뛰면 기존 리포트를 유지합니다. 실행기와 기존 리포트가 모두 없으면 `not_run`으로 집계해 **미실행**으로 표시합니다. PCAP 파일이 없어도 미실행입니다. 수집 오류는 ERROR finding으로 남으므로 파이프라인 프로세스 성공이 모든 항목 양호를 뜻하지 않습니다.

Docker 기본 진입점은 `python tools/run_all.py`입니다. 이미 로컬에 있는 `infraguard-linux-vulnerable` / `infraguard-linux-hardened` 이미지만 `--pull=never --network=none --read-only`로 실행하며, 없으면 fixture로 대체합니다. 외부 다운로드 금지로 이번 작업에서는 Dockerfile을 빌드하지 않았습니다. 패키지 다운로드가 별도로 허용된 실습 환경에서만 다음을 실행하세요.

```bash
docker build -t infraguard-linux-vulnerable docker/linux-vulnerable
docker build -t infraguard-linux-hardened docker/linux-hardened
```

### Windows 실제 로컬 점검

승인받은 Windows에서 실행합니다. Live 모드는 사실만 읽고, 관리자 권한이 필요한 항목은 권한이 없으면 ERROR와 사유를 남깁니다. `secedit /export` 임시 파일은 finally에서 삭제하며 정책을 적용하지 않습니다.

```powershell
powershell -NoProfile -File scripts/windows/windows_audit.ps1 -Mode Live -Scenario vulnerable
powershell -NoProfile -File scripts/windows/windows_audit.ps1 -Mode Facts -FactsFile samples/windows/hardened.facts.json -Scenario hardened -FixedTime 2026-12-12T00:00:00Z
```

pwsh 7이 있으면 명령 이름을 `pwsh`로 바꿀 수 있습니다. 커밋 리포트는 실제 PowerShell facts 실행 결과입니다.

### 대시보드

```bash
cd web
npm ci --offline
npm run dev
```

`http://127.0.0.1:5173`에서 확인하세요. 새 환경에 npm 캐시가 없다면 별도로 다운로드가 허용된 상황에서 `npm ci`가 필요합니다. 현재 환경은 캐시만 사용하는 `--offline`으로 검증했습니다.

```bash
npm run build
npm run lint
npx --offline tsc --noEmit
npm run preview
```

환경 전환, 모듈·상태·심각도 필터, 검색·정렬, 상세 패널, 시스템 다크모드와 375px 표 가로 스크롤을 구현했습니다. 원본 타입·미사용 선언은 strict tsc, 실행 코드는 TypeScript 내장 변환 후 ESLint로 검사합니다. 차트는 Recharts이며 번들을 분리해 크기 경고를 없앴습니다.

### Netlify 배포

1. 루트에서 `python tools/run_all.py --skip-docker` 실행 후 `reports/`와 `web/public/data/combined.json`을 커밋·push합니다.
2. Netlify에서 GitHub 저장소 `hck2025/InfraGuard`를 연결합니다.
3. `netlify.toml`의 **Base `web`**, **Build `npm ci && npm run build`**, **Publish `dist`**, **Node 20**을 사용합니다.
4. 배포 화면에서 환경 전환·상세 결과를 확인하고 README의 배포 링크 자리를 실제 URL로 바꿉니다.

Netlify에서는 Python·Bash·PowerShell을 실행하지 않고 커밋된 JSON만 제공합니다. AWS 키나 런타임 환경 변수는 필요하지 않습니다. 이번 작업에서는 Netlify 배포를 실행하지 않았습니다.

## 실제 AWS 계정 점검 방법

자동 분석은 `samples/aws/` mock만 사용합니다. `collectors/aws_collect.py`는 **작성만 했으며 이 작업과 테스트에서 실행하지 않았습니다**. boto3는 함수 내부에서 선택적으로 import합니다.

별도로 승인받은 계정을 점검할 때는 **읽기 전용 권한(SecurityAudit 관리형 정책)으로 실행**하세요. 정책만으로 모든 API가 허용되지 않을 수 있으며 권한 거부는 Errors에 남깁니다. 아래는 실행하지 않은 운영 참고 명령입니다. 승인과 boto3 의존성이 준비된 사용자 환경에서만 사용하세요.

```bash
python collectors/aws_collect.py --output .local/aws-capture --region ap-northeast-2
python -m analyzers.aws_audit .local/aws-capture --scenario vulnerable --fixed-time 2026-12-12T00:00:00Z
```

수집 범위는 EC2/Lambda 지정 리전, IAM/S3 계정 범위와 CloudTrail 목록이며 전체 리전을 순회하지 않습니다. API 요청 요금·제한·CloudTrail 기록량 및 기존 서비스 비용은 실행 전에 확인하세요. 환경 변수 등 민감한 원본이 포함될 수 있으므로 git 제외 디렉터리 `.local/`에만 보관하고 실제 결과를 커밋하지 마세요. 보고서의 시크릿 근거는 앞 4글자 외 마스킹합니다.

## Before / After 결과

고정 샘플 결과이며 실제 시스템 보안 수준을 나타내지 않습니다.

| 모듈 | 취약 점수 | 조치 후 점수 | 취약 FAIL → 조치 PASS |
|---|---:|---:|---:|
| Linux | 0 | 100 | 15 → 15 |
| Windows | 0 | 100 | 12 → 12 |
| Network | 0 | 100 | 10 → 10 |
| AWS | 0 | 100 | 16 → 16 |
| PCAP | 0 | 100 | 5 → 5 |
| **전체** | **0** | **100** | **58 → 58** |

실제 조치는 실행하지 않습니다. hardened는 조치 상태를 나타내는 별도 fixture이며 조치 절차는 finding의 remediation 텍스트로만 안내합니다.

## CI와 검증 기록

[GitHub Actions](.github/workflows/ci.yml)는 PR 또는 수동 실행에서 pytest, 합성 데이터 생성, fixture 파이프라인, 스키마·시크릿 검사, 웹 build/lint/tsc를 수행합니다. PowerShell이 없는 Ubuntu CI에서는 Windows 테스트를 skip하고 커밋된 리포트를 유지합니다.

이 세션의 외부 다운로드 금지를 지키기 위해 main push 자동 트리거는 넣지 않았고 호스팅 CI를 실행하지 않았습니다. 나중에 PR/수동으로 실행하면 GitHub 호스팅 환경에서 패키지를 설치합니다. 로컬 결과는 [진행 기록](docs/PROGRESS.md), 구현 판단은 [결정 기록](docs/DECISIONS.md)에 남깁니다.

## 한계와 향후 계획

- KISA 전체 항목과 공식 번호는 완전히 매핑하지 않았습니다. 원문 기준과 조직 정책에 따른 검토가 필요합니다.
- SSH Include/Match, 복잡한 PAM 스택은 제한적으로 처리합니다. Docker 빌드와 Windows Live OS·언어별 동작은 검증하지 않았습니다.
- iptables는 filter 테이블의 단순 포함관계만 분석합니다. NAT·사용자 체인 전체 흐름·부정 조건·고급 확장은 미해석 옵션으로 기록하며 결과를 수동 검토해야 합니다.
- AWS의 복잡한 Condition/NotPrincipal, 권한 경계·SCP·유효 권한 전체는 다루지 않습니다. 실제 수집기는 계정에서 검증하지 않았습니다.
- PCAP 지표는 의심 패턴이며 침해의 증거가 아닙니다. IPv6, IP 분할·TCP 스트림 재조립, 암호화 트래픽 복호화는 지원하지 않습니다. 대체 코덱은 classic Ethernet/IPv4만 지원합니다.
- 브라우저 연결 장애로 화면·375px·다크모드 직접 조작과 캡처는 수행하지 못했습니다. 관련 기능과 CSS는 코드 및 빌드로 확인했습니다.
- 향후 범위: KISA 기준 확대, Azure/GCP, 승인된 실시간 수집, PCAP 스트리밍, 별도 승인 절차를 갖춘 Ansible 조치 워크플로우.

## 면책

모든 데이터는 실습용 샘플/격리 환경에서 생성했습니다. 허가받은 시스템에서만 교육 목적으로 사용하세요. 외부 호스트 스캔·패킷 전송, 실제 AWS 자동 호출, 운영 시스템 자동 조치는 수행하지 않습니다.
