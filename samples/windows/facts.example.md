# Windows facts 형식

PowerShell 5.1 이상에서 `-Mode Facts -FactsFile <파일>`로 수집 없이 판정한다. 완전한 예시는 vulnerable.facts.json과 hardened.facts.json이다. 기본 Live 모드는 로컬 설정을 읽기 전용으로 수집한다. secedit 내보내기 임시 파일은 finally에서 삭제한다.

| 필드 | 형식 |
|---|---|
| Users | Name, SID(내장 계정 -500/-501), Enabled(boolean) 목록 |
| Policy | LockoutThreshold, MinimumPasswordLength, MaximumPasswordAge, ClearTextPassword 숫자 |
| Shares | 공유 이름 문자열 배열(IPC$는 제외하여 평가) |
| AutoShareServer / AutoShareWks | 레지스트리 숫자; 기본 자동 공유는 1 |
| FirewallProfiles | Domain, Private, Public의 Name, Enabled(boolean) |
| RDP | Disabled(boolean), UserAuthentication(숫자) |
| SMB1 | ServerEnabled 또는 FeatureEnabled(boolean); 하나라도 false면 양호 |
| RemoteRegistry | Status(Stopped/Running), StartType(Disabled/Manual/Automatic) |
| Audit | Logon, Logoff 각각 Success/Failure boolean |
| Errors | 선택 객체. WIN-xx를 키로 수집 실패 사유 문자열을 넣으면 해당 항목 ERROR |

누락된 필드는 안전하다고 가정하지 않고 ERROR로 반환한다. Live 관리자 권한이 없는 보안 정책·감사 항목은 evidence에 `관리자 권한 필요`를 표시한다. 언어별 net accounts/auditpol 문자열을 추측하지 않으며 auditpol 숫자 필드 해석이 불가능하면 ERROR로 남긴다.
