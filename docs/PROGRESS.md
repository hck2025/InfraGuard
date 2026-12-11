# 진행 상황

- [x] M0 저장소 골격 및 공통 모델
  - 공통 모델·Draft 2020-12 스키마·검증·누락 모듈 집계 구현. `pytest -q`: 3 passed.
- [x] M1 AWS mock 분석
  - 16개 점검과 mock·형식 문서·읽기 전용 수집기 작성. 실제 수집기는 실행하지 않음.
  - 전체 8 passed. 취약 16 FAIL / 조치 16 PASS, IPv6·그룹 정책·제한 없는 조건·누락 입력 검증.
- [x] M2 Network 분석
  - iptables filter·CIDR·포트 범위·상태·섀도잉, WireGuard/OpenVPN 점검 구현.
  - 전체 14 passed. 취약 10 FAIL / 조치 10 PASS, 미지원 옵션 근거 기록과 누락 NA 검증.
- [x] M3 Linux 점검
  - 읽기 전용 Bash 15개 점검·권한 fixture·Dockerfile 2종 구현. WSL 임시 디렉터리에서 취약 15 FAIL / 조치 15 PASS.
  - 전체 17 passed, Bash 문법과 리포트 스키마 검증 통과. shellcheck 미설치로 해당 선택 검증은 생략.
- [x] M4 Windows 점검
  - Collect/Evaluate 분리, 관리자 권한 오류, facts 문서·12개 점검 구현.
  - Windows PowerShell 5.1 facts 실제 실행: 취약 12 FAIL / 조치 12 PASS, 누락 facts ERROR. 전체 20 passed.
- [x] M5 파이프라인 및 웹
  - 오프라인 전체 파이프라인·결정적 집계·Recharts 한국어 대시보드·Netlify 설정 구현.
  - `run_all.py --skip-docker` 성공, 전체 21 passed(재실행 바이트 동일성 포함). npm ci/build/lint/tsc 통과, 빌드 경고 없음.
- [x] M6 PCAP 분석
  - scapy로 사설 IP 캡처 2개 합성, 오프라인 판독·5개 지표·IP 상위/시간대 차트 구현.
  - 취약 5 FAIL / 조치 5 PASS. 전체 27 passed(두 판독기 교차검증 포함), 10개 리포트 스키마 검증 및 웹 빌드 통과.
- [x] M7 문서 및 CI, 최종 점검
  - 한국어 README·58개 전체 항목표 및 생성기·시크릿 검사·PR/수동 GitHub Actions CI 작성.
  - 최종 pytest 30 passed. 전체 파이프라인·리포트 10개 검증·npm ci/build/lint/tsc 통과. Node 20.10에서도 경고 없이 검증.

## 최종 점검 결과 (2026-12-12 KST)

- [x] `pytest -q`: 30 passed, skip 없음 (PowerShell 5.1·WSL·scapy 경로 실제 실행).
- [x] `python tools/run_all.py --skip-docker`: 성공. Linux 15 / Windows 12 / Network 10 / AWS 16 / PCAP 5 항목, 시나리오별 총 58개. 취약 모두 FAIL, 조치 모두 PASS.
- [x] `python tools/validate.py`: 10개 리포트 Draft 2020-12 검증 통과.
- [x] `cd web`: `npm ci`, `npm run build`, `npm run lint`, `npx tsc --noEmit` 통과. npm에는 환경 변수 offline=true 적용(외부 다운로드 없음). Node 25.1 및 20.10 빌드·lint·tsc 통과, 빌드 경고 없음.
- [x] 시크릿 검사: `python tools/check_secrets.py` 통과. AKIA 형식 7개 모두 EXAMPLE/FAKE. 실제 시크릿·개인키 후보 없음.
- [x] `web/public/data/combined.json` 추적·커밋 확인. 고정 시간 재실행 바이트 동일성 테스트 통과.
- [x] README의 현재 환경용 가상환경·합성·파이프라인·검증·웹 명령 실행 확인. 별도 승인/외부 설치 전용 명령과 실제 AWS 수집 명령은 실행하지 않음.
- [x] M0~M7 체크 완료. 각 마일스톤 커밋·origin/main push 수행.

## 원격 반영 기록

- M0 `7c52a4b` / M1 `361753f` / M2 `c78b7f1` / M3 `ccb5f35` / M4 `a4158db` / M5 `e7349e6` / M6 `cd8c5f4`.
- 각 마일스톤 push 성공. 최종 Git 커밋 식별자는 `git log --oneline`에서 확인한다(자기 참조 해시를 문서에 넣지 않음).

## 다음 할 일
요청한 구현과 로컬 완료 기준 검증은 끝남. 후속 사용자 작업: Netlify 저장소 연결 후 배포, 브라우저 사용 가능 환경에서 화면 확인 및 스크린샷 추가.

## 알려진 이슈
Docker 빌드와 shellcheck는 외부 다운로드 금지/미설치로 선택 검증 생략. scapy의 libpcap 드라이버 경고는 오프라인 파일 읽기/쓰기에 영향을 주지 않음(패킷 전송·실시간 캡처는 사용하지 않음).

- 브라우저 host와 native pipe 연결 불가로 화면 직접 조작·375px·다크모드·스크린샷 검증은 미수행. 정적 코드·build/lint/tsc로 확인한 범위와 구별한다.
- GitHub 호스팅 CI는 PR/수동 트리거만 작성했고 이번 세션에는 실행하지 않았다. Netlify 배포도 수행하지 않았으며 README에 설정을 제공한다.
- 작업 중 별도로 나타난 루트 `package.json`, `package-lock.json`은 지정된 `web/` 프로젝트와 무관하여 수정·커밋하지 않고 보존했다.
