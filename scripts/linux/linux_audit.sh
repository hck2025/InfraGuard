#!/usr/bin/env bash
# Read-only Linux checks. Individual failures must not terminate the audit.
ROOT=""
SCENARIO="vulnerable"
FIXED_TIME=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --root) ROOT="${2%/}"; shift 2 ;;
        --scenario) SCENARIO="$2"; shift 2 ;;
        --fixed-time) FIXED_TIME="$2"; shift 2 ;;
        *) printf '알 수 없는 옵션: %s\n' "$1" >&2; exit 2 ;;
    esac
done
case "$SCENARIO" in vulnerable|hardened) ;; *) printf '잘못된 시나리오\n' >&2; exit 2 ;; esac
[ -n "$ROOT" ] && [ ! -d "$ROOT" ] && { printf 'fixture 디렉터리 없음\n' >&2; exit 2; }
[ -z "$FIXED_TIME" ] && FIXED_TIME=$(date -u +%Y-%m-%dT%H:%M:%SZ)

TITLES=("root 계정 원격 접속 제한" "비밀번호 관리 정책 설정" "계정 잠금 임계값 설정" "비밀번호 파일 보호" "root 이외의 UID 0 금지" "/etc/passwd 소유자 및 권한" "/etc/shadow 소유자 및 권한" "world writable 파일 점검" "불필요한 SUID/SGID 파일" "su 명령 사용 제한" "SSH 보안 설정" "평문 원격 서비스 비활성화" "세션 타임아웃 설정" "cron 파일 권한" "로그 설정")
SEVERITIES=(high high high high high high high high medium medium medium high low medium low)
EXPECTED=("PermitRootLogin no" "minlen>=8, 문자 종류>=3, PASS_MAX_DAYS 1~90" "잠금 deny 1~10" "passwd 필드 x, shadow 존재" "root 외 UID 0 없음" "root 소유, 허용 모드 644" "root 소유, 허용 모드 400" "world writable 파일·비 sticky 디렉터리 없음" "허용 목록 외 SUID/SGID 없음" "pam_wheel.so 활성화" "PasswordAuthentication no 또는 MaxAuthTries<=5, 빈 암호·X11 금지" "telnet/ftp/rsh/rlogin 패키지·서비스·포트 없음" "TMOUT 1~600, readonly 및 export" "cron root 소유, other 쓰기 금지" "auth/authpriv 로그 경로 정의")
REMEDIATIONS=("sshd_config의 PermitRootLogin을 no로 설정하세요." "pwquality 문자 종류와 길이, login.defs 사용 기간을 설정하세요." "PAM faillock/tally2 잠금 임계값을 1~10으로 설정하세요." "passwd의 암호 필드를 x로 사용하고 shadow를 보호하세요." "root 외 UID 0 계정의 UID와 필요성을 검토하세요." "passwd의 소유자를 root, 권한을 644 이하로 설정하세요." "배포판 영향을 검토한 뒤 shadow를 root:root 400 이하로 제한하세요." "불필요한 전체 쓰기 권한을 제거하세요." "허용하지 않은 실행 파일의 SUID/SGID 비트를 제거하세요." "su PAM 설정에 pam_wheel.so를 활성화하세요." "SSH 암호 인증/시도 횟수, 빈 암호와 X11 전달을 제한하세요." "평문 원격 서비스와 패키지를 제거하고 해당 포트를 닫으세요." "프로파일에 TMOUT=600과 readonly/export를 설정하세요." "cron 파일의 소유자와 other 쓰기 권한을 제한하세요." "rsyslog/syslog-ng에 인증 로그 저장 경로를 설정하세요.")

escape() {
    local value="$1"
    value=${value//\\/\\\\}; value=${value//\"/\\\"}
    value=${value//$'\n'/\\n}; value=${value//$'\r'/\\r}; value=${value//$'\t'/\\t}
    value=${value//$'\b'/\\b}; value=${value//$'\f'/\\f}
    local output="" char code i
    for ((i=0; i<${#value}; i++)); do
        char="${value:i:1}"
        printf -v code '%d' "'$char"
        if ((code < 32)); then printf -v char '\\u%04x' "$code"; fi
        output+="$char"
    done
    printf '%s' "$output"
}
config() {
    local file="$1" key="$2"
    [ -r "$ROOT$file" ] || return 1
    awk -v key="$key" '{sub(/#.*/, ""); gsub(/=/, " "); if(tolower($1)==tolower(key)) v=$2} END {print v}' "$ROOT$file"
}
active() { awk '{sub(/#.*/, ""); if($0 ~ /[^[:space:]]/) print}' "$1"; }
number() { [[ "$1" =~ ^[0-9]+$ ]]; }
decide() { if [ "$1" = 1 ]; then STATUS=PASS; else STATUS=FAIL; fi; EVIDENCE="$2"; }
missing() { STATUS=ERROR; EVIDENCE="읽기 권한 또는 파일 확인 필요: $1"; }

check_lnx_01() {
    [ -r "$ROOT/etc/ssh/sshd_config" ] || { missing /etc/ssh/sshd_config; return; }
    local value; value=$(config /etc/ssh/sshd_config PermitRootLogin)
    decide "$([ "${value,,}" = no ] && echo 1)" "PermitRootLogin=${value:-미설정} (/etc/ssh/sshd_config, 마지막 유효값)"
}
check_lnx_02() {
    [ -r "$ROOT/etc/security/pwquality.conf" ] && [ -r "$ROOT/etc/login.defs" ] || { missing 'pwquality.conf/login.defs'; return; }
    local length classes days count=0 value key good=0
    length=$(config /etc/security/pwquality.conf minlen); classes=$(config /etc/security/pwquality.conf minclass); days=$(config /etc/login.defs PASS_MAX_DAYS)
    for key in dcredit ucredit lcredit ocredit; do value=$(config /etc/security/pwquality.conf "$key"); [[ "$value" =~ ^-[1-9][0-9]*$ ]] && ((count+=1)); done
    if number "$length" && number "$days" && ((length>=8 && days>=1 && days<=90)); then
        if { number "$classes" && ((classes>=3)); } || ((count>=3)); then good=1; fi
    fi
    decide "$good" "minlen=${length:-없음}, minclass=${classes:-없음}, 음수 credit 종류=$count, PASS_MAX_DAYS=${days:-없음}"
}
check_lnx_03() {
    local values value good=0
    values=$(for file in "$ROOT"/etc/pam.d/*; do [ -f "$file" ] && active "$file"; done | grep -E 'pam_(faillock|tally2)\.so' | grep -oE 'deny[[:space:]]*=[[:space:]]*[0-9]+' | sed 's/.*=[[:space:]]*//')
    value=$(config /etc/security/faillock.conf deny); [ -n "$value" ] && values="$values $value"
    local seen=0 invalid=0
    for value in $values; do seen=1; number "$value" && ((value>=1 && value<=10)) || invalid=1; done
    ((seen==1 && invalid==0)) && good=1
    decide "$good" "PAM deny 값=${values:-미설정}"
}
check_lnx_04() {
    [ -r "$ROOT/etc/passwd" ] || { missing /etc/passwd; return; }
    local bad; bad=$(awk -F: 'NF && $2!="x" {print $1}' "$ROOT/etc/passwd")
    decide "$([ -z "$bad" ] && [ -f "$ROOT/etc/shadow" ] && echo 1)" "passwd x 미사용 계정=${bad:-없음}, shadow 존재=$([ -f "$ROOT/etc/shadow" ] && echo yes || echo no)"
}
check_lnx_05() {
    [ -r "$ROOT/etc/passwd" ] || { missing /etc/passwd; return; }
    local bad; bad=$(awk -F: '$3==0 && $1!="root" {print $1}' "$ROOT/etc/passwd")
    decide "$([ -z "$bad" ] && echo 1)" "root 외 UID 0 계정=${bad:-없음}"
}
permissions() {
    local file="$1" allowed="$2" info owner mode good=0 note=""
    info=$(stat -c '%u %a %G' "$ROOT$file" 2>/dev/null) || { missing "$file"; return; }
    read -r owner mode group <<< "$info"
    if ((owner==0 && (8#$mode & ~8#$allowed)==0)); then good=1; fi
    [ "$file" = /etc/shadow ] && [ "$mode" = 640 ] && [ "$group" = shadow ] && note=' (일부 배포판 기본값 root:shadow 640, 본 기준은 FAIL)'
    decide "$good" "$file uid=$owner mode=$mode group=$group$note"
}
check_lnx_06() { permissions /etc/passwd 644; }
check_lnx_07() { permissions /etc/shadow 400; }
scan_paths() {
    local paths=() path
    for path in etc usr var; do [ -d "$ROOT/$path" ] && paths+=("$ROOT/$path"); done
    [ ${#paths[@]} -gt 0 ] || return 1
    find "${paths[@]}" -xdev "$@" 2>/dev/null
}
check_lnx_08() {
    local bad rc
    bad=$(scan_paths \( -type f -o -type d ! -perm -1000 \) -perm -0002 -printf '%p\n'); rc=$?
    [ "$rc" != 0 ] && { missing 'world writable 검색 일부 경로'; return; }
    bad=${bad//"$ROOT"/}
    decide "$([ -z "$bad" ] && echo 1)" "world writable 경로=${bad:-없음}"
}
check_lnx_09() {
    local files rc file base bad=""
    files=$(scan_paths -type f \( -perm -4000 -o -perm -2000 \) -printf '%p\n'); rc=$?
    [ "$rc" != 0 ] && { missing 'SUID/SGID 검색 일부 경로'; return; }
    while IFS= read -r file; do
        [ -z "$file" ] && continue
        base=${file##*/}
        case "$base" in passwd|su|sudo|mount|umount|chsh|chfn|newgrp|gpasswd|ping|ssh-keysign|ssh-agent|unix_chkpwd|expiry|chage|crontab|polkit-agent-helper-1|dbus-daemon-launch-helper) ;; *) bad+="${file//"$ROOT"/} ";; esac
    done <<< "$files"
    decide "$([ -z "$bad" ] && echo 1)" "허용 목록 외 SUID/SGID=${bad:-없음}"
}
check_lnx_10() {
    [ -r "$ROOT/etc/pam.d/su" ] || { missing /etc/pam.d/su; return; }
    local found; found=$(active "$ROOT/etc/pam.d/su" | grep 'pam_wheel\.so')
    decide "$([ -n "$found" ] && echo 1)" "pam_wheel.so=${found:-비활성}"
}
check_lnx_11() {
    [ -r "$ROOT/etc/ssh/sshd_config" ] || { missing /etc/ssh/sshd_config; return; }
    local password tries empty x11 good=0
    password=$(config /etc/ssh/sshd_config PasswordAuthentication); tries=$(config /etc/ssh/sshd_config MaxAuthTries)
    empty=$(config /etc/ssh/sshd_config PermitEmptyPasswords); x11=$(config /etc/ssh/sshd_config X11Forwarding)
    if [ "${empty,,}" = no ] && [ "${x11,,}" = no ]; then
        if [ "${password,,}" = no ] || { number "$tries" && ((tries>=1 && tries<=5)); }; then good=1; fi
    fi
    decide "$good" "PasswordAuthentication=${password:-미설정}, MaxAuthTries=${tries:-미설정}, PermitEmptyPasswords=${empty:-미설정}, X11Forwarding=${x11:-미설정}"
}
check_lnx_12() {
    local packages="" services="" ports="" file
    if [ -n "$ROOT" ]; then
        [ -r "$ROOT/var/lib/dpkg/status" ] || { STATUS=NA; EVIDENCE='fixture에 패키지 목록 없음; 실행 중 포트는 확인하지 않음'; return; }
        packages=$(awk 'BEGIN{RS=""} /Status: install ok installed/ && /Package: (telnetd|telnet|inetutils-telnetd|vsftpd|rsh-server|rsh-client|rlogin)(\n|$)/ {print $0}' "$ROOT/var/lib/dpkg/status" | grep '^Package:')
    else
        command -v dpkg-query >/dev/null && packages=$(dpkg-query -W -f='${Package} ${Status}\n' 2>/dev/null | grep -E '^(telnetd|telnet|inetutils-telnetd|vsftpd|rsh-server|rsh-client|rlogin) install ok installed')
        if command -v ss >/dev/null; then ports=$(ss -lntuH 2>/dev/null | awk '$5 ~ /:(21|23|512|513|514)$/'); else STATUS=MANUAL; EVIDENCE='ss 명령 없음: 리스닝 포트 수동 확인 필요'; return; fi
    fi
    for file in "$ROOT"/etc/inetd.conf "$ROOT"/etc/xinetd.d/*; do
        [ -f "$file" ] || continue
        services+=$(active "$file" | grep -E '(^|[[:space:]])(telnet|ftp|rsh|rlogin)([[:space:]]|$)')
    done
    for file in "$ROOT"/etc/systemd/system/*.wants/{telnet*,vsftpd*,rsh*,rlogin*}; do [ -e "$file" ] && services+="${file##*/} "; done
    decide "$([ -z "$packages$services$ports" ] && echo 1)" "설치 패키지=${packages:-없음}, 서비스=${services:-없음}, 리스닝=${ports:-fixture는 설정만 확인}"
}
check_lnx_13() {
    local text="" file value good=0
    for file in "$ROOT"/etc/profile "$ROOT"/etc/profile.d/*; do [ -f "$file" ] && text+="$(active "$file")"$'\n'; done
    value=$(printf '%s' "$text" | grep -oE 'TMOUT[[:space:]]*=[[:space:]]*[0-9]+' | tail -1 | sed 's/.*=[[:space:]]*//')
    if number "$value" && ((value>=1 && value<=600)) && [[ "$text" =~ readonly[[:space:]]+TMOUT ]] && [[ "$text" =~ export[[:space:]]+TMOUT ]]; then good=1; fi
    decide "$good" "TMOUT=${value:-미설정}, readonly=$([[ "$text" =~ readonly[[:space:]]+TMOUT ]] && echo yes || echo no), export=$([[ "$text" =~ export[[:space:]]+TMOUT ]] && echo yes || echo no)"
}
check_lnx_14() {
    local file info owner mode count=0 bad=""
    for file in "$ROOT"/etc/crontab "$ROOT"/etc/cron.* "$ROOT"/etc/cron.*/*; do
        [ -e "$file" ] || continue; ((count+=1))
        info=$(stat -c '%u %a' "$file" 2>/dev/null) || { missing 'cron 속성 읽기'; return; }
        read -r owner mode <<< "$info"
        ((owner!=0 || (8#$mode & 8#002)!=0)) && bad+="${file//"$ROOT"/}:$owner/$mode "
    done
    [ "$count" = 0 ] && { STATUS=NA; EVIDENCE='cron 파일 없음'; return; }
    decide "$([ -z "$bad" ] && echo 1)" "cron 검사=$count, 미충족=${bad:-없음}"
}
check_lnx_15() {
    local file found=""
    for file in "$ROOT"/etc/rsyslog.conf "$ROOT"/etc/rsyslog.d/* "$ROOT"/etc/syslog-ng/syslog-ng.conf; do
        [ -f "$file" ] || continue
        found+=$(active "$file" | grep -E '(auth|authpriv).*(/var/log/|file\()')
    done
    decide "$([ -n "$found" ] && echo 1)" "인증 로그 설정=${found:-없음}"
}

if [ -n "$ROOT" ]; then TARGET="fixture:linux/$SCENARIO"; else TARGET="local:$(hostname)"; fi
printf '{"schema_version":"1.0","module":"linux","scenario":"%s","target":"%s","scanned_at":"%s","tool_version":"0.1.0","findings":[' "$SCENARIO" "$(escape "$TARGET")" "$(escape "$FIXED_TIME")"
for ((index=0; index<15; index++)); do
    STATUS=ERROR; EVIDENCE='점검 함수 실행 실패'
    printf -v function 'check_lnx_%02d' "$((index+1))"
    "$function" || { STATUS=ERROR; EVIDENCE='점검 실패: 파일·권한·명령을 확인하세요.'; }
    [ "$index" -gt 0 ] && printf ','
    if ((index<5)); then printf -v reference '"U-%02d"' "$((index+1))"; else reference=null; fi
    printf '{"id":"LNX-%02d","kisa_ref":%s,"title":"%s","category":"서버 설정","severity":"%s","status":"%s","evidence":"%s","expected":"%s","remediation":"%s","references":[]}' "$((index+1))" "$reference" "${TITLES[index]}" "${SEVERITIES[index]}" "$STATUS" "$(escape "$EVIDENCE")" "$(escape "${EXPECTED[index]}")" "$(escape "${REMEDIATIONS[index]}")"
done
printf ']}\n'
