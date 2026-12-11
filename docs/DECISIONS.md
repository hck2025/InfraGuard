# 결정 기록

- 2026-12-12: 원본 지침 `docs/AGENTS.md`를 유지하고 루트 AGENTS.md에서 연결한다.
- 2026-12-12: 외부 다운로드 금지에 따라 의존성은 로컬 설치본·캐시만 사용하며 Docker 이미지 pull, 외부 참고 자료 요청은 하지 않는다. 명시적으로 요청된 git push는 예외로 수행한다.
- 2026-12-12: fixture의 소유권·POSIX 모드 검증은 Windows 파일시스템 대신 WSL 임시 디렉터리에서 수행한다.
- 2026-12-12: 누락·파손된 입력은 양호로 간주하지 않고 ERROR 또는 NA로 구별하며, 비율 점수는 Python과 UI 모두 반올림된 집계 결과를 사용한다.
- 2026-12-12: pytest는 pip의 기존 HTTP 캐시 wheel에서, jsonschema는 WSL에 설치된 4.10.3과 순수 Python 의존성에서 가상환경에 복사하여 오프라인 검증한다. 요구사항의 jsonschema 최소 버전을 4.10으로 둔다(Draft 2020-12 지원).
- 2026-12-12: Dockerfile은 작성하되 외부 다운로드 금지로 빌드하지 않는다. 이 환경의 Linux 검증은 WSL root 소유 임시 fixture만 사용한다. shellcheck는 미설치로 선택 검증을 생략한다.
- 2026-12-12: M4의 pwsh 표기는 §2 PowerShell 5.1 호환 및 §7 powershell 허용과 함께 해석한다. 설치된 Windows PowerShell 5.1에서 스크립트 자체를 facts 모드로 실행하여 리포트를 생성한다(리포트 모방 금지 준수). .ps1은 5.1의 한국어 해석을 위해 UTF-8 BOM을 사용한다.
- 2026-12-12: run_all은 외부 통신 금지 때문에 Docker 이미지 자동 pull/build 대신 이미 로컬에 있는 프로젝트 이미지만 network=none으로 실행하고, 없으면 fixture로 대체한다. Dockerfile의 수동 빌드는 별도 환경에서 수행할 수 있도록 문서화한다.
- 2026-12-12: npm 캐시의 실제 tarball에서 메타데이터를 복원해 격리된 로컬 캐시를 만들었다. 이어 로컬에 제공된 Recharts 3.11.3 캐시를 확인해 정식 의존성으로 고정했으며 모든 npm 설치는 --offline으로 실행했다. SVG 대체 구현은 최종 코드에서 제거했다.
- 2026-12-12: 별도 TypeScript ESLint 파서 다운로드를 피하기 위해 TS/TSX 실행 코드를 TypeScript 내장 변환기로 JSX 변환 후 ESLint로 검사하고, 원본의 타입·미사용 선언은 strict tsc로 검사한다.
- 2026-12-12: DNS 터널링 의심 임계값은 같은 출발지·목적지에서 조건을 만족하는 질의 5개, 레이블 엔트로피는 Shannon bits/character로 결정했다. 스캔/SSH는 60초 슬라이딩 윈도우이며 SSH SYN 재전송은 제외한다.
- 2026-12-12: M6 시작 시 scapy가 없어 classic Ethernet/IPv4 표준 라이브러리 코덱도 구현했다. 이후 로컬 scapy 2.8.0 설치본이 확인되어 커밋 PCAP은 scapy로 생성·검증했고, 대체 코덱과의 판독 결과도 테스트했다. 드라이버 없이 파일만 읽고 쓴다.
- 2026-12-12: 외부 다운로드 금지 상태에서 hosted CI를 자동 시작하지 않도록 CI는 pull_request/workflow_dispatch로 구성했다. 사용자 후속 PR/수동 실행은 GitHub 환경에서 표준 의존성 설치를 수행하며, 이 세션에는 실행하지 않았다.
- 2026-12-12: 브라우저 도구의 browser host 및 native pipe가 모두 연결되지 않아 화면 직접 조작 검증은 미수행으로 기록하고 README의 스크린샷 자리를 유지한다. Netlify는 방법만 요청되었으므로 배포하지 않는다.
- 2026-12-12: 최종 리뷰에서 AWS evidence에 실제 설정값을 추가했고 액세스 키 90일 경계는 초 단위로 평가했다. Linux SUID 허용 목록에는 표준 chage/crontab/ssh-agent도 포함했다.
- 2026-12-12: 작업 중 별도 생성된 루트 package.json/package-lock.json은 작성 주체가 확인되지 않아 보존하며 마일스톤 커밋에 포함하지 않는다. 실제 웹 의존성은 web/package*.json에 고정되어 있다.
