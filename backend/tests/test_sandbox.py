"""The sandbox checks, run against made-up AWS answers."""

import copy
import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "sandbox" / "verify.py"
spec = importlib.util.spec_from_file_location("sandbox_verify", SCRIPT)
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)

OUTPUTS = {
    "bucket": "tfscan-sandbox-1",
    "vpc_id": "vpc-1",
    "role_name": "tfscan-sandbox-app",
    "s3_prefix_list_id": "pl-1",
}
HTTPS = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443}
GOOD = {
    "get-public-access-block": {
        "PublicAccessBlockConfiguration": dict.fromkeys(
            ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True
        )
    },
    "get-bucket-policy-status": {"PolicyStatus": {"IsPublic": False}},
    "get-bucket-encryption": {
        "ServerSideEncryptionConfiguration": {
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        }
    },
    "get-bucket-versioning": {"Status": "Enabled"},
    "get-bucket-ownership-controls": {"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}},
    "describe-security-groups": {
        "SecurityGroups": [
            {"GroupName": "default", "IpPermissions": [], "IpPermissionsEgress": []},
            {
                "GroupName": "tfscan-sandbox-app",
                "IpPermissions": [{**HTTPS, "IpRanges": [{"CidrIp": "10.42.0.0/24"}]}],
                "IpPermissionsEgress": [{**HTTPS, "PrefixListIds": [{"PrefixListId": "pl-1"}]}],
            },
        ]
    },
    "describe-vpcs": {"Vpcs": [{"CidrBlock": "10.42.0.0/24"}]},
    "describe-internet-gateways": {"InternetGateways": []},
    "describe-network-interfaces": {"NetworkInterfaces": []},
    "get-role": {
        "Role": {
            "Arn": "arn:aws:iam::111122223333:role/tfscan-sandbox-app",
            "AssumeRolePolicyDocument": {"Statement": [{"Principal": {"Service": "ec2.amazonaws.com"}}]},
        }
    },
}


def failures(monkeypatch, answers, drift=0, anonymous=403, allow_all=False):
    def aws(*args, **_):
        if args[1] == "simulate-principal-policy":
            action, resource = args[5], args[7]
            allowed = allow_all or (
                action == "s3:GetObject" and resource.startswith("arn:aws:s3:::tfscan-sandbox-1/app/")
            )
            return {"EvaluationResults": [{"EvalDecision": "allowed" if allowed else "implicitDeny"}]}
        return answers[args[1]]

    monkeypatch.setattr(verify, "aws", aws)
    monkeypatch.setattr(verify, "anonymous_status", lambda bucket: anonymous)
    return [name for name, holds in verify.live_checks(OUTPUTS, drift) if not holds()]


def test_correct_sandbox_passes(monkeypatch):
    assert failures(monkeypatch, GOOD) == []


def test_every_kind_of_problem_is_noticed(monkeypatch):
    bad = copy.deepcopy(GOOD)
    bad["get-public-access-block"]["PublicAccessBlockConfiguration"]["BlockPublicPolicy"] = False
    default, app = bad["describe-security-groups"]["SecurityGroups"]
    default["IpPermissionsEgress"] = [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    app["IpPermissions"].append({**HTTPS, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]})
    bad["get-role"]["Role"]["AssumeRolePolicyDocument"]["Statement"].append({"Principal": "*"})
    found = failures(monkeypatch, bad, drift=2, anonymous=200, allow_all=True)
    assert {
        "Terraform plan shows no difference between the code and AWS",
        "All four public access block settings are on",
        "A request without credentials gets 403",
        "The default security group has no rules",
        "The app group accepts only HTTPS from inside the VPC",
        "Only the EC2 service can assume the role",
        "The role cannot read other buckets",
        "The role cannot delete objects",
    } <= set(found)


def test_a_check_that_cannot_run_counts_as_failed(monkeypatch, tmp_path, capsys):
    def denied():
        raise verify.AwsError("AccessDenied for arn:aws:iam::111122223333:user/me")

    monkeypatch.setattr(verify, "EVIDENCE", tmp_path)
    assert verify.report("Title", [("Works", lambda: True), ("Denied", denied)], "out.md") == 1
    text = (tmp_path / "out.md").read_text()
    assert "| Works | pass |" in text
    assert "| Denied | FAIL (could not check" in text
    assert "111122223333" not in text + capsys.readouterr().out


def change(kind, action="create", **after):
    return {"address": f"{kind}.x", "mode": "managed", "type": kind, "change": {"actions": [action], "after": after}}


@pytest.mark.parametrize(
    ("resource", "code"),
    [
        (change("aws_s3_bucket"), 0),
        (change("aws_instance"), 1),
        (change("aws_nat_gateway"), 1),
        (change("aws_vpc_endpoint", vpc_endpoint_type="Gateway"), 0),
        (change("aws_vpc_endpoint", vpc_endpoint_type="Interface"), 1),
    ],
)
def test_plan_refuses_anything_billed_by_the_hour(resource, code):
    assert verify.plan({"resource_changes": [resource]}) == code


def test_evidence_hides_identifiers():
    text = "arn:aws:iam::111122223333:role/x vpc-0a1b2c3d4e5f60718 tfscan-sandbox-20261231011500000000000001"
    assert verify.redact(text) == "arn:aws:iam::<account>:role/x vpc-<id> tfscan-sandbox-<id>"
