# AWS mock / 수집 파일 형식

각 시나리오는 아래 6개 UTF-8 JSON 파일을 사용한다. 실제 API 응답에서 필요한 필드를 추출하고 관련 API 응답을 리소스에 합친 형식이며 수집기 출력과 동일하다. 실제 AWS API는 테스트와 파이프라인에서 호출하지 않는다.

| 파일 | 필드 |
|---|---|
| meta.json | as_of(시간대 포함 ISO 날짜), account_alias |
| s3.json | Buckets: Name, PublicAccessBlockConfiguration, Policy(객체 또는 JSON 문자열), ServerSideEncryptionConfiguration.Rules, Versioning.Status; AccountPublicAccessBlock |
| ec2.json | SecurityGroups[].IpPermissions, Reservations[].Instances[].MetadataOptions, Volumes[].Encrypted |
| iam.json | Users(UserName, LoginProfile, MFADevices, AccessKeys), Groups, Roles, Policies(Arn, PolicyDocument), AccountSummary |
| lambda.json | Functions(FunctionName, Role, RolePolicies[정책 문서], Environment.Variables, FunctionUrlConfig) |
| cloudtrail.json | Trails(Name, IsMultiRegionTrail, IsLogging) |

IAM 사용자·그룹·역할은 AttachedPolicies(PolicyArn)와 InlinePolicies(PolicyDocument)를 가진다. 관리형 정책 본문은 Policies에서 ARN으로 연결한다. 역할 정책 본문은 Lambda의 RolePolicies에도 병합한다. API 목록은 수집기에서 페이지를 모두 읽는다.

없는 리소스는 빈 목록, 없는 선택 설정은 빈 객체이다. 권한 오류 등은 Errors 목록(operation, code)으로 남기며 해당 서비스는 ERROR로 평가한다. 파일 누락과 JSON 오류도 ERROR다. 자격증명은 모두 FAKE/EXAMPLE인 샘플이며 evidence에서 앞 4글자 외 마스킹한다. 키 나이는 시스템 시간이 아닌 meta.as_of 기준이다.
