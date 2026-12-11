# 전체 점검 항목

`docs/AGENTS.md`의 항목표에서 생성한 58개 기준이다. 실행: `python tools/generate_checklist.py`.

KISA 번호는 Linux 첫 5개만 매핑하며 나머지는 null이다. Network/AWS/PCAP은 자체 점검 항목이며 공식 KISA 번호를 주장하지 않는다.

PASS 양호 · FAIL 취약 · NA 해당 없음 · MANUAL 수동 확인 · ERROR 점검 실패. 점수는 high 3, medium 2, low 1로 PASS/(PASS+FAIL)를 가중 계산한다.

## 5.1 Linux (`scripts/linux/linux_audit.sh`)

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

## 5.2 Windows (`scripts/windows/windows_audit.ps1`)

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

## 5.3 Network (`analyzers/network_audit.py`)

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

## 5.4 AWS (`analyzers/aws_audit.py`)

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

## 5.5 PCAP (`analyzers/pcap_audit.py`) — M6

| ID | 항목 | 심각도 | 판단 기준 (FAIL 조건) |
|---|---|---|---|
| PCP-01 | 포트 스캔 | high | 단일 출발지가 60초 안에 같은 목적지의 서로 다른 포트 20개 이상에 SYN 전송 |
| PCP-02 | SSH 무차별 대입 | high | 단일 출발지가 60초 안에 같은 목적지의 22번 포트로 새 연결 10개 이상 |
| PCP-03 | 평문 자격증명 | high | FTP `USER`/`PASS`, Telnet(23) 페이로드, HTTP `Authorization: Basic` 발견 (evidence 마스킹) |
| PCP-04 | DNS 터널링 의심 | medium | 질의 이름 레이블 길이 40자 이상이거나 Shannon 엔트로피 4.0 이상인 질의가 일정 수 이상 |
| PCP-05 | 평문 프로토콜 사용 | low | 21, 23, 80번 포트 트래픽 존재 |
