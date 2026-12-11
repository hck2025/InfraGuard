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
- [ ] M7 문서 및 CI, 최종 점검

## 다음 할 일
M7 한국어 README·전체 항목표·CI·최종 점검 및 화면 확인.

## 알려진 이슈
Docker 빌드와 shellcheck는 외부 다운로드 금지/미설치로 선택 검증 생략. scapy의 libpcap 드라이버 경고는 오프라인 파일 읽기/쓰기에 영향을 주지 않음(패킷 전송·실시간 캡처는 사용하지 않음).
