"""Read-only optional collector. Never invoked by tests, CI or run_all.py.

Run only after explicitly authorizing access to an AWS account. Uses the
SecurityAudit managed policy; individual denied calls are recorded in Errors.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path


def collect(output, region):
    import boto3
    from botocore.exceptions import ClientError

    session = boto3.Session(region_name=region)
    errors = {}

    def call(service, operation, **kwargs):
        try:
            client = session.client(service)
            if client.can_paginate(operation):
                result = {}
                for page in client.get_paginator(operation).paginate(**kwargs):
                    for key, value in page.items():
                        if isinstance(value, list):
                            result.setdefault(key, []).extend(value)
                return result
            return getattr(client, operation)(**kwargs)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in ("NoSuchBucketPolicy", "NoSuchPublicAccessBlockConfiguration", "ServerSideEncryptionConfigurationNotFoundError", "NoSuchEntity", "ResourceNotFoundException"):
                return {}
            errors.setdefault(service, []).append({"operation": operation, "code": code})
            return {}

    account = call("sts", "get_caller_identity")["Account"]
    s3 = {"Buckets": call("s3", "list_buckets").get("Buckets", []),
          "AccountPublicAccessBlock": call("s3control", "get_public_access_block", AccountId=account).get("PublicAccessBlockConfiguration", {})}
    for b in s3["Buckets"]:
        for operation, key, source in [("get_public_access_block", "PublicAccessBlockConfiguration", "PublicAccessBlockConfiguration"), ("get_bucket_policy", "Policy", "Policy"), ("get_bucket_encryption", "ServerSideEncryptionConfiguration", "ServerSideEncryptionConfiguration")]:
            b[key] = call("s3", operation, Bucket=b["Name"]).get(source, {})
        b["Versioning"] = call("s3", "get_bucket_versioning", Bucket=b["Name"])
    ec2 = {}
    for operation, key in [("describe_security_groups", "SecurityGroups"), ("describe_instances", "Reservations"), ("describe_volumes", "Volumes")]:
        ec2[key] = call("ec2", operation).get(key, [])

    policies = {}

    def entity_policies(kind, name):
        namearg = {kind.title() + "Name": name}
        attached = call("iam", f"list_attached_{kind}_policies", **namearg).get("AttachedPolicies", [])
        for p in attached:
            arn = p["PolicyArn"]
            version = call("iam", "get_policy", PolicyArn=arn).get("Policy", {}).get("DefaultVersionId")
            if version:
                policies[arn] = call("iam", "get_policy_version", PolicyArn=arn, VersionId=version).get("PolicyVersion", {}).get("Document", {})
        inline = []
        for name_ in call("iam", f"list_{kind}_policies", **namearg).get("PolicyNames", []):
            inline.append({"PolicyDocument": call("iam", f"get_{kind}_policy", PolicyName=name_, **namearg).get("PolicyDocument", {})})
        return attached, inline

    iam = {"AccountSummary": call("iam", "get_account_summary").get("SummaryMap", {})}
    for kind, key in [("user", "Users"), ("group", "Groups"), ("role", "Roles")]:
        iam[key] = call("iam", "list_" + key.lower()).get(key, [])
        for e in iam[key]:
            name = e[kind.title() + "Name"]
            e["AttachedPolicies"], e["InlinePolicies"] = entity_policies(kind, name)
            if kind == "user":
                e["LoginProfile"] = call("iam", "get_login_profile", UserName=name).get("LoginProfile")
                e["MFADevices"] = call("iam", "list_mfa_devices", UserName=name).get("MFADevices", [])
                e["AccessKeys"] = call("iam", "list_access_keys", UserName=name).get("AccessKeyMetadata", [])
    iam["Policies"] = [{"Arn": arn, "PolicyDocument": doc} for arn, doc in policies.items()]
    functions = call("lambda", "list_functions").get("Functions", [])
    for f in functions:
        f["FunctionUrlConfig"] = call("lambda", "get_function_url_config", FunctionName=f["FunctionName"])
        role = next((r for r in iam["Roles"] if r["Arn"] == f["Role"]), None)
        if role is None:
            errors.setdefault("lambda", []).append({"operation": "resolve_role", "code": "RoleMissing"})
            f["RolePolicies"] = []
        else:
            f["RolePolicies"] = [policies[p["PolicyArn"]] for p in role["AttachedPolicies"]] + [p["PolicyDocument"] for p in role["InlinePolicies"]]
    trails = call("cloudtrail", "describe_trails").get("trailList", [])
    for t in trails:
        t.update(call("cloudtrail", "get_trail_status", Name=t["TrailARN"]))
    bundles = {"s3": s3, "ec2": ec2, "iam": iam, "lambda": {"Functions": functions}, "cloudtrail": {"Trails": trails},
               "meta": {"as_of": datetime.now(timezone.utc).isoformat(), "account_alias": "authorized-account"}}
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    for name, data in bundles.items():
        data["Errors"] = errors.get(name, []) + (errors.get("s3control", []) if name == "s3" else [])
        (output / f"{name}.json").write_text(json.dumps(data, default=str, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="승인받은 계정에서만 사용하는 읽기 전용 수집기")
    parser.add_argument("--output", required=True, help="커밋하지 않을 로컬 디렉터리")
    parser.add_argument("--region", default="ap-northeast-2")
    args = parser.parse_args()
    collect(args.output, args.region)
