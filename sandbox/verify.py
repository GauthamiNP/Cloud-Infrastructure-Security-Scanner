"""Checks the sandbox against AWS. Run it through sandbox.sh.

It uses only the standard library and the AWS CLI, so it runs in CloudShell as is.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

NAME = "tfscan-sandbox"
REGION = os.environ.get("TF_VAR_region", "us-east-1")
EVIDENCE = Path(__file__).resolve().parent / "evidence"

# None of these has an hourly charge. A plan with anything else is refused.
FREE_TYPES = {
    "aws_default_security_group",
    "aws_iam_role",
    "aws_iam_role_policy",
    "aws_route_table",
    "aws_route_table_association",
    "aws_s3_bucket",
    "aws_s3_bucket_lifecycle_configuration",
    "aws_s3_bucket_ownership_controls",
    "aws_s3_bucket_policy",
    "aws_s3_bucket_public_access_block",
    "aws_s3_bucket_server_side_encryption_configuration",
    "aws_s3_bucket_versioning",
    "aws_security_group",
    "aws_subnet",
    "aws_vpc",
    "aws_vpc_endpoint",
}


class AwsError(RuntimeError):
    pass


def aws(*args: str, region: str = REGION) -> dict:
    command = ["aws", *args, "--region", region, "--output", "json"]
    done = subprocess.run(command, capture_output=True, text=True)  # noqa: S603
    if done.returncode:
        raise AwsError(done.stderr.strip())
    return json.loads(done.stdout) if done.stdout.strip() else {}


def redact(text: str) -> str:
    """Hide account numbers, resource IDs and the generated end of the bucket name."""
    text = re.sub(r"(?<![\w.])\d{12}(?!\w)", "<account>", text)
    text = re.sub(r"\b((?:vpc|vpce|subnet|sg|sgr|rtb|rtbassoc|eni|pl|acl|dopt)-)[0-9a-f]{8,17}\b", r"\1<id>", text)
    text = re.sub(r"\b(A[KRSI][A-Z]A)[A-Z0-9]{12,}\b", r"\1<id>", text)
    return re.sub(rf"{NAME}-[0-9a-f]{{20,}}", f"{NAME}-<id>", text)


def account() -> int:
    """Show the plan and credits, so they can be compared before and after."""
    aws("sts", "get-caller-identity")
    print("Signed in to AWS.")
    try:
        # The API answers in us-east-1 only.
        state = aws("freetier", "get-account-plan-state", region="us-east-1")
    except AwsError as error:
        print(f"Could not read your plan and credits. Look them up in the console first.\n{redact(str(error))}")
        return 0
    credits = state.get("accountPlanRemainingCredits") or {}
    lines = [
        f"Plan: {state.get('accountPlanType', 'unknown')} ({state.get('accountPlanStatus', 'unknown')})",
        f"Credits left: {credits.get('amount', 'unknown')} {credits.get('unit', '')}".rstrip(),
        f"Plan ends: {state.get('accountPlanExpirationDate', 'no date given')}",
    ]
    if state.get("accountPlanType") == "PAID":
        lines.append("This is a paid plan, so AWS bills your card for anything that credits do not cover.")
    print("\n".join(lines))
    with (EVIDENCE / "credits.txt").open("a") as log:
        log.write("\n".join([now(), *lines, ""]) + "\n")
    return 0


def plan(document: dict) -> int:
    changes = [
        c
        for c in document.get("resource_changes", [])
        if c["mode"] == "managed" and c["change"]["actions"] not in (["no-op"], ["read"])
    ]
    refused = sorted({c["type"] for c in changes} - FREE_TYPES)
    # An interface endpoint has an hourly charge, a gateway endpoint does not.
    kind = "vpc_endpoint_type"
    refused += [
        f"{c['address']} (not a gateway endpoint)"
        for c in changes
        if c["type"] == "aws_vpc_endpoint" and (c["change"]["after"] or {}).get(kind, "Gateway") != "Gateway"
    ]
    for c in changes:
        print(f"{'/'.join(c['change']['actions']):<8}{c['address']}")
    if refused:
        print(f"\nStopped, because these are not on the list of free types: {', '.join(refused)}")
        return 1
    print(f"\n{len(changes)} changes, none with an hourly charge.")
    return 0


def anonymous_status(bucket: str) -> int:
    url = f"https://{bucket}.s3.{REGION}.amazonaws.com/"
    try:
        with urllib.request.urlopen(url, timeout=15) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


def rules(group: dict, direction: str) -> list[tuple]:
    """Flatten the rules of a security group to (protocol, from, to, source)."""
    found = []
    for rule in group[direction]:
        sources = [r["CidrIp"] for r in rule.get("IpRanges", [])]
        sources += [r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])]
        sources += [r["PrefixListId"] for r in rule.get("PrefixListIds", [])]
        sources += [r["GroupId"] for r in rule.get("UserIdGroupPairs", [])]
        found += [(rule["IpProtocol"], rule.get("FromPort"), rule.get("ToPort"), s) for s in sources]
    return sorted(found, key=str)


def simulate(role_arn: str, action: str, resource: str) -> bool:
    result = aws(
        "iam", "simulate-principal-policy", "--policy-source-arn", role_arn,
        "--action-names", action, "--resource-arns", resource,
    )  # fmt: skip
    return result["EvaluationResults"][0]["EvalDecision"] == "allowed"


def live_checks(out: dict[str, str], drift: int):
    """Yield (what is checked, a function that returns whether it holds)."""
    bucket, vpc, role = out["bucket"], out["vpc_id"], out["role_name"]
    arn = f"arn:aws:s3:::{bucket}"

    yield "Terraform plan shows no difference between the code and AWS", lambda: drift == 0

    # Storage
    yield (
        "All four public access block settings are on",
        lambda: (
            list(aws("s3api", "get-public-access-block", "--bucket", bucket)["PublicAccessBlockConfiguration"].values())
            == [True] * 4
        ),
    )
    yield (
        "AWS rates the bucket policy as not public",
        lambda: not aws("s3api", "get-bucket-policy-status", "--bucket", bucket)["PolicyStatus"]["IsPublic"],
    )
    yield "A request without credentials gets 403", lambda: anonymous_status(bucket) == 403
    yield (
        "Objects are encrypted by default",
        lambda: (
            aws("s3api", "get-bucket-encryption", "--bucket", bucket)["ServerSideEncryptionConfiguration"]["Rules"][0][
                "ApplyServerSideEncryptionByDefault"
            ]["SSEAlgorithm"]
            == "AES256"
        ),
    )
    yield (
        "Versioning is on",
        lambda: aws("s3api", "get-bucket-versioning", "--bucket", bucket).get("Status") == "Enabled",
    )
    yield (
        "ACLs are off",
        lambda: (
            aws("s3api", "get-bucket-ownership-controls", "--bucket", bucket)["OwnershipControls"]["Rules"][0][
                "ObjectOwnership"
            ]
            == "BucketOwnerEnforced"
        ),
    )

    # Network
    groups = {
        g["GroupName"]: g
        for g in aws("ec2", "describe-security-groups", "--filters", f"Name=vpc-id,Values={vpc}")["SecurityGroups"]
    }
    app = groups[f"{NAME}-app"]
    cidr = aws("ec2", "describe-vpcs", "--vpc-ids", vpc)["Vpcs"][0]["CidrBlock"]
    yield (
        "The default security group has no rules",
        lambda: not rules(groups["default"], "IpPermissions") + rules(groups["default"], "IpPermissionsEgress"),
    )
    yield (
        "The app group accepts only HTTPS from inside the VPC",
        lambda: rules(app, "IpPermissions") == [("tcp", 443, 443, cidr)],
    )
    yield (
        "The app group can only reach S3",
        lambda: rules(app, "IpPermissionsEgress") == [("tcp", 443, 443, out["s3_prefix_list_id"])],
    )
    yield (
        "The VPC has no internet gateway",
        lambda: (
            not aws("ec2", "describe-internet-gateways", "--filters", f"Name=attachment.vpc-id,Values={vpc}")[
                "InternetGateways"
            ]
        ),
    )
    yield (
        "The VPC has no machines or network interfaces",
        lambda: (
            not aws("ec2", "describe-network-interfaces", "--filters", f"Name=vpc-id,Values={vpc}")["NetworkInterfaces"]
        ),
    )

    # Permissions, answered by the IAM policy simulator
    details = aws("iam", "get-role", "--role-name", role)["Role"]
    trust = details["AssumeRolePolicyDocument"]["Statement"]
    role_arn = details["Arn"]
    yield (
        "Only the EC2 service can assume the role",
        lambda: [s["Principal"] for s in trust] == [{"Service": "ec2.amazonaws.com"}],
    )
    yield "The role can read its own folder", lambda: simulate(role_arn, "s3:GetObject", f"{arn}/app/file")
    for title, action, resource in (
        ("The role cannot read the rest of the bucket", "s3:GetObject", f"{arn}/other/file"),
        ("The role cannot read other buckets", "s3:GetObject", "arn:aws:s3:::another-bucket/app/file"),
        ("The role cannot delete objects", "s3:DeleteObject", f"{arn}/app/file"),
        ("The role cannot change the bucket policy", "s3:PutBucketPolicy", arn),
        ("The role cannot pass roles", "iam:PassRole", role_arn),
    ):
        yield title, lambda action=action, resource=resource: not simulate(role_arn, action, resource)


def gone_checks():
    yield (
        "No sandbox VPC is left",
        lambda: not aws("ec2", "describe-vpcs", "--filters", f"Name=tag:Project,Values={NAME}")["Vpcs"],
    )
    yield (
        "No sandbox bucket is left",
        lambda: not [b for b in aws("s3api", "list-buckets").get("Buckets") or [] if b["Name"].startswith(f"{NAME}-")],
    )
    yield (
        "No sandbox role is left",
        lambda: not [r for r in aws("iam", "list-roles")["Roles"] if r["RoleName"].startswith(f"{NAME}-")],
    )


def report(title: str, checks, target: str) -> int:
    failed = 0
    lines = [f"# {title}", "", f"{now()}, region {REGION}", "", "| Check | Result |", "| --- | --- |"]
    for name, holds in checks:
        note = ""
        try:
            result = "pass" if holds() else "FAIL"
        except (AwsError, KeyError, IndexError, OSError) as error:
            result = "FAIL"
            note = " (could not check: " + " ".join(redact(f"{type(error).__name__} {error}").split())[:200] + ")"
        failed += result == "FAIL"
        print(f"{result}  {name}{note}")
        lines.append(f"| {name} | {result}{note} |")
    (EVIDENCE / target).write_text("\n".join(lines) + "\n")
    print(
        f"\n{failed} failed. Written to evidence/{target}" if failed else f"\nAll passed. Written to evidence/{target}"
    )
    return int(failed > 0)


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")  # noqa: UP017 (CloudShell has Python 3.9)


def main(args: list[str]) -> int:
    EVIDENCE.mkdir(exist_ok=True)
    command = args[0]
    if command == "account":
        return account()
    if command == "plan":
        return plan(json.load(sys.stdin))
    if command == "redact":
        sys.stdout.write(redact(sys.stdin.read()))
        return 0
    if command == "live":
        outputs = {k: v["value"] for k, v in json.loads(Path(args[1]).read_text()).items()}
        return report("Sandbox compared with its Terraform code", live_checks(outputs, int(args[2])), "2-verify.md")
    if command == "gone":
        return report("Sandbox cleanup", gone_checks(), "3-cleanup.md")
    raise SystemExit(f"Unknown command {command}")


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except AwsError as error:
        sys.exit(f"AWS refused the request: {redact(str(error))}")
