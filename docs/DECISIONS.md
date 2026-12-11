# 결정 기록

- 2026-12-12: 원본 지침 `docs/AGENTS.md`를 유지하고 루트 AGENTS.md에서 연결한다.
- 2026-12-12: 외부 다운로드 금지에 따라 의존성은 로컬 설치본·캐시만 사용하며 Docker 이미지 pull, 외부 참고 자료 요청은 하지 않는다. 명시적으로 요청된 git push는 예외로 수행한다.
- 2026-12-12: fixture의 소유권·POSIX 모드 검증은 Windows 파일시스템 대신 WSL 임시 디렉터리에서 수행한다.
- 2026-12-12: 누락·파손된 입력은 양호로 간주하지 않고 ERROR 또는 NA로 구별하며, 비율 점수는 Python과 UI 모두 반올림된 집계 결과를 사용한다.
- 2026-12-12: pytest는 pip의 기존 HTTP 캐시 wheel에서, jsonschema는 WSL에 설치된 4.10.3과 순수 Python 의존성에서 가상환경에 복사하여 오프라인 검증한다. 요구사항의 jsonschema 최소 버전을 4.10으로 둔다(Draft 2020-12 지원).
- 2026-12-12: Dockerfile은 작성하되 외부 다운로드 금지로 빌드하지 않는다. 이 환경의 Linux 검증은 WSL root 소유 임시 fixture만 사용한다. shellcheck는 미설치로 선택 검증을 생략한다.
- 2026-12-12: M4의 pwsh 표기는 §2 PowerShell 5.1 호환 및 §7 powershell 허용과 함께 해석한다. 설치된 Windows PowerShell 5.1에서 스크립트 자체를 facts 모드로 실행하여 리포트를 생성한다(리포트 모방 금지 준수). .ps1은 5.1의 한국어 해석을 위해 UTF-8 BOM을 사용한다.
