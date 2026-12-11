param(
    [ValidateSet('Live', 'Facts')][string]$Mode = 'Live',
    [string]$FactsFile,
    [ValidateSet('vulnerable', 'hardened')][string]$Scenario = 'vulnerable',
    [string]$FixedTime
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$Checks = @(
    @('Administrator 계정 이름 변경', 'high', '내장 관리자 계정을 별도 이름으로 변경하세요.'),
    @('Guest 계정 비활성화', 'high', 'Guest 계정을 비활성화하세요.'),
    @('계정 잠금 임계값', 'high', '계정 잠금 임계값을 1~5회로 설정하세요.'),
    @('비밀번호 최소 길이', 'high', '비밀번호 최소 길이를 8자 이상으로 설정하세요.'),
    @('비밀번호 최대 사용 기간', 'medium', '비밀번호 최대 사용 기간을 1~90일로 설정하세요.'),
    @('해독 가능한 암호화로 암호 저장 안 함', 'high', '해독 가능한 암호 저장을 비활성화하세요.'),
    @('하드디스크 기본 공유 제거', 'high', '드라이브 기본 공유를 제거하거나 자동 공유 생성을 끄세요.'),
    @('Windows 방화벽 활성화', 'high', 'Domain/Private/Public 방화벽을 활성화하세요.'),
    @('RDP 네트워크 수준 인증', 'medium', 'RDP를 끄거나 NLA를 활성화하세요.'),
    @('SMBv1 비활성화', 'high', 'SMBv1 서버 또는 선택 기능을 비활성화하세요.'),
    @('원격 레지스트리 서비스 중지', 'medium', 'RemoteRegistry를 중지하고 Disabled/Manual로 설정하세요.'),
    @('로그온 이벤트 감사 정책', 'medium', 'Logon/Logoff 하위 범주의 성공·실패 감사를 설정하세요.')
)

function Read-RegistryValue($Path, $Name, $Default) {
    $value = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $value) { return $Default }
    return $value.$Name
}

function Collect-Facts {
    $f = @{}
    $errors = @{}
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    try {
        $f.Users = @(Get-LocalUser | ForEach-Object { @{ Name = $_.Name; SID = $_.SID.Value; Enabled = [bool]$_.Enabled } })
    } catch { $errors['WIN-01'] = '로컬 계정 수집 실패'; $errors['WIN-02'] = '로컬 계정 수집 실패' }
    if ($admin) {
        $temporary = [IO.Path]::GetTempFileName()
        try {
            $null = & net.exe accounts
            & secedit.exe /export /cfg $temporary /quiet | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'secedit 실패' }
            $policy = @{}
            Get-Content -LiteralPath $temporary | ForEach-Object {
                if ($_ -match '^\s*(\w+)\s*=\s*(-?\d+)') { $policy[$matches[1]] = [int]$matches[2] }
            }
            $f.Policy = @{ LockoutThreshold = $policy.LockoutBadCount; MinimumPasswordLength = $policy.MinimumPasswordLength; MaximumPasswordAge = $policy.MaximumPasswordAge; ClearTextPassword = $policy.ClearTextPassword }
        } catch { 3..6 | ForEach-Object { $errors[('WIN-{0:00}' -f $_)] = '보안 정책 수집 실패' } }
        finally { Remove-Item -LiteralPath $temporary -ErrorAction SilentlyContinue }
    } else { 3..6 | ForEach-Object { $errors[('WIN-{0:00}' -f $_)] = '관리자 권한 필요' } }
    try {
        $f.Shares = @(Get-SmbShare | Select-Object -ExpandProperty Name)
        $f.AutoShareServer = Read-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' AutoShareServer 1
        $f.AutoShareWks = Read-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' AutoShareWks 1
    } catch { $errors['WIN-07'] = '공유 설정 수집 실패' }
    try { $f.FirewallProfiles = @(Get-NetFirewallProfile | ForEach-Object { @{ Name = $_.Name; Enabled = ([int]$_.Enabled -eq 1) } }) }
    catch { $errors['WIN-08'] = '방화벽 수집 실패: 관리자 권한 필요 여부 확인' }
    try {
        $f.RDP = @{ Disabled = ((Read-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fDenyTSConnections 0) -eq 1); UserAuthentication = (Read-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' UserAuthentication 0) }
    } catch { $errors['WIN-09'] = 'RDP 레지스트리 수집 실패' }
    try { $f.SMB1 = @{ ServerEnabled = [bool](Get-SmbServerConfiguration).EnableSMB1Protocol } }
    catch { $errors['WIN-10'] = 'SMBv1 설정 수집 실패: 관리자 권한 필요 여부 확인' }
    try {
        $service = Get-Service RemoteRegistry
        $start = Read-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteRegistry' Start 2
        $f.RemoteRegistry = @{ Status = [string]$service.Status; StartType = switch ($start) { 3 { 'Manual' } 4 { 'Disabled' } default { 'Automatic' } } }
    } catch { $errors['WIN-11'] = 'RemoteRegistry 서비스 수집 실패' }
    if ($admin) {
        try {
            $f.Audit = @{}
            foreach ($entry in @(@('Logon', '{0CCE9215-69AE-11D9-BED3-505054503030}'), @('Logoff', '{0CCE9216-69AE-11D9-BED3-505054503030}'))) {
                $raw = & auditpol.exe /get "/subcategory:$($entry[1])" /r
                if ($LASTEXITCODE -ne 0) { throw 'auditpol 실패' }
                # The numeric setting is independent of the OS display language.
                $record = @($raw | ConvertFrom-Csv)[0]
                $setting = @($record.PSObject.Properties | Where-Object { $_.Value -match '^[0-3]$' } | Select-Object -Last 1)
                if ($setting.Count -ne 1) { throw '감사 숫자 설정 해석 불가' }
                $f.Audit[$entry[0]] = @{ Success = (([int]$setting[0].Value -band 1) -ne 0); Failure = (([int]$setting[0].Value -band 2) -ne 0) }
            }
        } catch { $errors['WIN-12'] = '감사 정책 수집·해석 실패: auditpol 수동 확인 필요' }
    } else { $errors['WIN-12'] = '관리자 권한 필요' }
    $f.Errors = $errors
    return ($f | ConvertTo-Json -Depth 6 | ConvertFrom-Json)
}

function Assert-Value($Value, $Name) {
    if ($null -eq $Value) { throw "누락된 facts: $Name" }
}
function Result($Good, $Evidence) { return @{ Status = $(if ($Good) { 'PASS' } else { 'FAIL' }); Evidence = $Evidence } }
function Check-Win-01($f) {
    $u = @($f.Users | Where-Object { $_.SID -match '-500$' })
    if ($u.Count -ne 1) { throw 'SID -500 계정 누락/중복' }
    return (Result ($u[0].Name -ine 'Administrator') "SID -500 이름=$($u[0].Name)")
}
function Check-Win-02($f) {
    $u = @($f.Users | Where-Object { $_.SID -match '-501$' })
    if ($u.Count -ne 1) { throw 'SID -501 계정 누락/중복' }
    Assert-Value $u[0].Enabled 'Guest.Enabled'
    return (Result ($u[0].Enabled -eq $false) "SID -501 Enabled=$($u[0].Enabled)")
}
function Check-Win-03($f) { Assert-Value $f.Policy.LockoutThreshold LockoutThreshold; return (Result ($f.Policy.LockoutThreshold -ge 1 -and $f.Policy.LockoutThreshold -le 5) "LockoutThreshold=$($f.Policy.LockoutThreshold)") }
function Check-Win-04($f) { Assert-Value $f.Policy.MinimumPasswordLength MinimumPasswordLength; return (Result ($f.Policy.MinimumPasswordLength -ge 8) "MinimumPasswordLength=$($f.Policy.MinimumPasswordLength)") }
function Check-Win-05($f) { Assert-Value $f.Policy.MaximumPasswordAge MaximumPasswordAge; return (Result ($f.Policy.MaximumPasswordAge -ge 1 -and $f.Policy.MaximumPasswordAge -le 90) "MaximumPasswordAge=$($f.Policy.MaximumPasswordAge)") }
function Check-Win-06($f) { Assert-Value $f.Policy.ClearTextPassword ClearTextPassword; return (Result ($f.Policy.ClearTextPassword -eq 0) "ClearTextPassword=$($f.Policy.ClearTextPassword)") }
function Check-Win-07($f) {
    Assert-Value $f.Shares Shares
    $drives = @($f.Shares | Where-Object { $_ -match '^[A-Za-z]\$$' })
    return (Result ($drives.Count -eq 0 -or $f.AutoShareServer -eq 0 -or $f.AutoShareWks -eq 0) "드라이브 공유=$($drives -join ','), AutoShareServer=$($f.AutoShareServer), AutoShareWks=$($f.AutoShareWks)")
}
function Check-Win-08($f) {
    $profiles = @($f.FirewallProfiles)
    foreach ($name in @('Domain', 'Private', 'Public')) { if (@($profiles | Where-Object { $_.Name -eq $name }).Count -ne 1) { throw "프로필 누락/중복: $name" } }
    return (Result (@($profiles | Where-Object { $_.Enabled -ne $true }).Count -eq 0) "프로필=$((@($profiles | ForEach-Object { "$($_.Name)=$($_.Enabled)" })) -join ',')")
}
function Check-Win-09($f) { Assert-Value $f.RDP.Disabled RDP.Disabled; Assert-Value $f.RDP.UserAuthentication RDP.UserAuthentication; return (Result ($f.RDP.Disabled -eq $true -or $f.RDP.UserAuthentication -eq 1) "RDP 비활성=$($f.RDP.Disabled), NLA=$($f.RDP.UserAuthentication)") }
function Check-Win-10($f) {
    if ($null -eq $f.SMB1.ServerEnabled -and $null -eq $f.SMB1.FeatureEnabled) { throw 'SMB1 facts 누락' }
    $good = ($null -ne $f.SMB1.ServerEnabled -and $f.SMB1.ServerEnabled -eq $false) -or ($null -ne $f.SMB1.FeatureEnabled -and $f.SMB1.FeatureEnabled -eq $false)
    return (Result $good "SMB1 서버=$($f.SMB1.ServerEnabled), 선택 기능=$($f.SMB1.FeatureEnabled)")
}
function Check-Win-11($f) { Assert-Value $f.RemoteRegistry.Status RemoteRegistry.Status; return (Result ($f.RemoteRegistry.Status -eq 'Stopped' -and $f.RemoteRegistry.StartType -in @('Disabled', 'Manual')) "RemoteRegistry=$($f.RemoteRegistry.Status)/$($f.RemoteRegistry.StartType)") }
function Check-Win-12($f) {
    Assert-Value $f.Audit.Logon.Success Audit.Logon; Assert-Value $f.Audit.Logoff.Failure Audit.Logoff
    return (Result ($f.Audit.Logon.Success -eq $true -and $f.Audit.Logon.Failure -eq $true -and $f.Audit.Logoff.Success -eq $true -and $f.Audit.Logoff.Failure -eq $true) "Logon 성공=$($f.Audit.Logon.Success)/실패=$($f.Audit.Logon.Failure), Logoff 성공=$($f.Audit.Logoff.Success)/실패=$($f.Audit.Logoff.Failure)")
}

if ($Mode -eq 'Facts') {
    if (-not $FactsFile) { throw 'FactsFile이 필요합니다.' }
    $facts = Get-Content -Raw -Encoding UTF8 -LiteralPath $FactsFile | ConvertFrom-Json
    $target = "fixture:windows/$Scenario"
} else { $facts = Collect-Facts; $target = "local:$env:COMPUTERNAME" }
if (-not $FixedTime) { $FixedTime = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') }
$findings = @()
for ($i = 1; $i -le $Checks.Count; $i++) {
    $id = 'WIN-{0:00}' -f $i
    try {
        if ($null -ne $facts.Errors -and $null -ne $facts.Errors.$id) { throw $facts.Errors.$id }
        $result = & ('Check-Win-{0:00}' -f $i) $facts
    } catch { $result = @{ Status = 'ERROR'; Evidence = $_.Exception.Message } }
    $row = $Checks[$i - 1]
    $findings += [ordered]@{ id = $id; kisa_ref = $null; title = $row[0]; category = 'Windows 설정'; severity = $row[1]; status = $result.Status; evidence = $result.Evidence; expected = $row[2]; remediation = $row[2]; references = @() }
}
[ordered]@{ schema_version = '1.0'; module = 'windows'; scenario = $Scenario; target = $target; scanned_at = $FixedTime; tool_version = '0.1.0'; findings = $findings } | ConvertTo-Json -Depth 6
