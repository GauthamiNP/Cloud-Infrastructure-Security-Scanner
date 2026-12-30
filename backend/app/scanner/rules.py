"""Custom rules for the AWS mistakes that most often lead to a breach.

Each rule lists the Checkov checks that report the same problem. When both
engines flag a resource, the report shows one finding, not several.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any

from ..models import Category, Finding, Severity
from . import policies
from .parser import Block, Config, as_list, get, is_true, is_unknown


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    category: Category
    why: str
    fix: str
    fix_code: str
    replaces: frozenset[str] = frozenset()


@dataclass
class Hit:
    rule: Rule
    block: Block
    line: int
    title: str | None = None
    related: set[str] = field(default_factory=set)
    """Other resource addresses Checkov may use for the same problem."""
    fix_code: str | None = None

    def finding(self) -> Finding:
        snippet = self.block.source[self.line - 1].strip()
        if self.rule.category == "secrets":
            snippet = mask(snippet)
        return Finding(
            rule_id=self.rule.id,
            title=self.title or self.rule.title,
            severity=self.rule.severity,
            category=self.rule.category,
            engine="custom",
            resource=self.block.address,
            file=self.block.file,
            line=self.line,
            start_line=self.block.start,
            end_line=self.block.end,
            snippet=snippet,
            why=self.rule.why,
            fix=self.rule.fix,
            fix_code=self.rule.fix_code if self.fix_code is None else self.fix_code,
        )


def _ckv(*numbers: int, graph: tuple[int, ...] = ()) -> frozenset[str]:
    return frozenset([f"CKV_AWS_{n}" for n in numbers] + [f"CKV2_AWS_{n}" for n in graph])


def mask(line: str) -> str:
    line = re.sub(r'(=\s*)"[^"]*"', r'\1"********"', line)
    return ACCESS_KEY.sub("********", line)


ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")

_BROAD_IAM = _ckv(1, 49, 62, 63, 107, 108, 109, 110, 111, 286, 287, 288, 289, 290, 355, 356, graph=(40,))

RULES: dict[str, Rule] = {
    rule.id: rule
    for rule in (
        Rule(
            "IAM-001",
            "Policy grants full administrator access",
            "critical",
            "iam",
            "Anyone who gets hold of this identity can read, change or delete everything in the account.",
            "List only the actions this identity needs, and name the resources it needs them on.",
            """policy = jsonencode({
  Version = "2012-10-17"
  Statement = [{
    Effect   = "Allow"
    Action   = ["s3:GetObject", "s3:PutObject"]
    Resource = "${aws_s3_bucket.example.arn}/*"
  }]
})""",
            _BROAD_IAM,
        ),
        Rule(
            "IAM-002",
            "Policy allows every action of a service on all resources",
            "high",
            "iam",
            "A service wildcard includes destructive actions and any action AWS adds later, on every resource.",
            "Replace the wildcard with the actions that are used, and limit resources to specific ARNs.",
            """statement {
  actions   = ["s3:GetObject", "s3:PutObject"]
  resources = ["${aws_s3_bucket.example.arn}/*"]
}""",
            _BROAD_IAM,
        ),
        Rule(
            "IAM-003",
            "Policy allows privilege escalation",
            "high",
            "iam",
            "These IAM actions on all resources let an identity give itself more access, up to full administrator.",
            "Limit the action to named roles, and restrict iam:PassRole to the service that needs it.",
            """statement {
  actions   = ["iam:PassRole"]
  resources = [aws_iam_role.example.arn]

  condition {
    test     = "StringEquals"
    variable = "iam:PassedToService"
    values   = ["ec2.amazonaws.com"]
  }
}""",
            _BROAD_IAM,
        ),
        Rule(
            "IAM-004",
            "Role can be assumed by any AWS account",
            "critical",
            "iam",
            'A trust policy with Principal "*" and no condition lets anyone with an AWS account take this role.',
            "Name the account, role or service that should assume the role.",
            """assume_role_policy = jsonencode({
  Version = "2012-10-17"
  Statement = [{
    Effect    = "Allow"
    Action    = "sts:AssumeRole"
    Principal = { AWS = "arn:aws:iam::111122223333:role/ci" }
  }]
})""",
            _ckv(60),
        ),
        Rule(
            "IAM-005",
            "AdministratorAccess is attached",
            "critical",
            "iam",
            "The managed AdministratorAccess policy gives this identity full control of the account.",
            "Attach a policy written for this workload instead.",
            "policy_arn = aws_iam_policy.example.arn",
            _ckv(274),
        ),
        Rule(
            "IAM-006",
            "Long-lived access key is created",
            "medium",
            "iam",
            "Static keys do not expire, and Terraform stores the secret key in its state file.",
            "Use an IAM role with temporary credentials. If a key is unavoidable, create and rotate it "
            "outside Terraform.",
            """resource "aws_iam_role" "example" {
  name               = "example"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}""",
        ),
        Rule(
            "IAM-007",
            "Policy allows everything except a short list",
            "high",
            "iam",
            "Allow with NotAction grants every action that is not listed, including ones AWS adds later.",
            "Use Action with the specific permissions that are needed.",
            """statement {
  actions   = ["ec2:DescribeInstances"]
  resources = ["*"]
}""",
            _BROAD_IAM,
        ),
        Rule(
            "STO-001",
            "Bucket ACL makes objects public",
            "critical",
            "storage",
            "A public ACL lets anyone on the internet reach the objects. With public-read-write they can also "
            "upload or overwrite them.",
            "Turn ACLs off, block public access and serve public files through CloudFront.",
            """resource "aws_s3_bucket_ownership_controls" "example" {
  bucket = aws_s3_bucket.example.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}""",
            _ckv(20, 57),
        ),
        Rule(
            "STO-002",
            "Bucket policy allows anonymous access",
            "critical",
            "storage",
            'Principal "*" without a condition gives everyone on the internet the listed actions.',
            "Name the accounts or roles that need access.",
            """Principal = { AWS = "arn:aws:iam::111122223333:root" }""",
            _ckv(70),
        ),
        Rule(
            "STO-003",
            "Bucket does not fully block public access",
            "high",
            "storage",
            "Without all four settings, one later ACL or policy change can make the bucket public.",
            "Add a public access block with all four settings on.",
            """resource "aws_s3_bucket_public_access_block" "example" {
  bucket                  = aws_s3_bucket.example.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}""",
            _ckv(53, 54, 55, 56, graph=(6,)),
        ),
        Rule(
            "STO-004",
            "Database is reachable from the internet",
            "critical",
            "storage",
            "A publicly accessible database gets a public address, so attackers can reach its login directly.",
            "Keep the database private and connect from inside the VPC.",
            "publicly_accessible = false",
            _ckv(17),
        ),
        Rule(
            "STO-005",
            "Data is not encrypted at rest",
            "high",
            "storage",
            "Disks, snapshots and backups hold readable data. Encryption usually cannot be switched on later "
            "without rebuilding.",
            "Turn on storage encryption, ideally with your own KMS key.",
            """storage_encrypted = true
kms_key_id        = aws_kms_key.example.arn""",
            _ckv(3, 16, 42, 96),
        ),
        Rule(
            "NET-001",
            "Remote admin port is open to the internet",
            "critical",
            "network",
            "SSH and RDP ports open to everyone are scanned constantly and attacked with stolen passwords and keys.",
            "Allow only your own network, or drop the rule and use SSM Session Manager.",
            """ingress {
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["10.20.0.0/16"]
}""",
            _ckv(24, 25),
        ),
        Rule(
            "NET-002",
            "Database port is open to the internet",
            "critical",
            "network",
            "Anyone can try to log in to the data store or exploit an unpatched version.",
            "Allow only the security group of the application that uses it.",
            """source_security_group_id = aws_security_group.app.id""",
        ),
        Rule(
            "NET-003",
            "All ports are open to the internet",
            "critical",
            "network",
            "Every service on the attached machines is exposed, including ones nobody meant to publish.",
            "Remove the rule and allow only the ports and sources that are needed.",
            """ingress {
  from_port = 8443
  to_port   = 8443
  protocol  = "tcp"
  self      = true
}""",
            _ckv(24, 25, 260, 277),
        ),
        Rule(
            "NET-004",
            "Non-web port is open to the internet",
            "medium",
            "network",
            "Only ports 80 and 443 usually need to be public. Other open ports widen the attack surface.",
            "Limit the source to known networks, or put the service behind a load balancer.",
            """cidr_blocks = ["10.0.0.0/16"]""",
        ),
        Rule(
            "NET-005",
            "Outbound traffic is unrestricted",
            "low",
            "network",
            "If a machine is compromised, nothing limits where it can send data.",
            "Allow only the destinations and ports the workload uses.",
            """egress {
  from_port   = 443
  to_port     = 443
  protocol    = "tcp"
  cidr_blocks = ["10.0.0.0/16"]
}""",
            _ckv(382),
        ),
        Rule(
            "NET-006",
            "Instance has a public IP address",
            "medium",
            "network",
            "The instance can be reached directly, so its security group is the only protection left.",
            "Place it in a private subnet behind a load balancer.",
            "associate_public_ip_address = false",
            _ckv(88),
        ),
        Rule(
            "NET-007",
            "Load balancer accepts unencrypted HTTP",
            "medium",
            "network",
            "Logins, cookies and personal data travel in clear text and can be read or changed on the way.",
            "Serve HTTPS, and make the HTTP listener redirect to it.",
            """default_action {
  type = "redirect"

  redirect {
    port        = "443"
    protocol    = "HTTPS"
    status_code = "HTTP_301"
  }
}""",
            _ckv(2, 103, graph=(20,)),
        ),
        Rule(
            "SEC-001",
            "Credential is written in the code",
            "critical",
            "secrets",
            "Everyone who can read the repository or its history has this credential.",
            "Change the credential now, then load it from Secrets Manager or let AWS manage it.",
            "manage_master_user_password = true",
            _ckv(41, 45, 46),
        ),
        Rule(
            "SEC-002",
            "Instance allows the old metadata service",
            "medium",
            "secrets",
            "With IMDSv1, a request forgery bug in the application can leak the instance role's credentials.",
            "Require IMDSv2 session tokens.",
            """metadata_options {
  http_endpoint = "enabled"
  http_tokens   = "required"
}""",
            _ckv(79),
        ),
    )
}

WORLD = {"0.0.0.0/0", "::/0"}
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
DATABASE_PORTS = {
    1433: "SQL Server",
    1521: "Oracle",
    3306: "MySQL",
    5432: "PostgreSQL",
    5439: "Redshift",
    6379: "Redis",
    9200: "OpenSearch",
    11211: "Memcached",
    27017: "MongoDB",
}
ESCALATION = (
    "iam:PassRole",
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachGroupPolicy",
    "iam:PutUserPolicy",
    "iam:PutRolePolicy",
    "iam:PutGroupPolicy",
    "iam:UpdateAssumeRolePolicy",
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:UpdateLoginProfile",
    "iam:AddUserToGroup",
)


def run(config: Config) -> list[Hit]:
    checks: tuple[Callable[[Config], Iterator[Hit]], ...] = (
        iam_permissions,
        iam_trust,
        iam_attachments,
        iam_keys,
        public_buckets,
        databases_and_disks,
        security_groups,
        instances,
        listeners,
        hardcoded_credentials,
    )
    return [hit for check in checks for hit in check(config)]


# IAM


def iam_permissions(config: Config) -> Iterator[Hit]:
    for block in config.resources(
        "aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"
    ):
        # A referenced data source is reported once, on the data source itself.
        if not config.policy_document(block.get("policy"), block.module):
            yield from _permissions(block, policies.attached(config, block, "policy"))
    for block in config.resources("aws_iam_role"):
        for inline in block.blocks("inline_policy"):
            document = policies.decode_policy(get(inline, "policy", block.scope))
            yield from _permissions(block, policies.from_json(block.scope.resolve(document)))
    for block in config.blocks:
        if block.kind == "data" and block.type == "aws_iam_policy_document":
            statements = policies.from_data_source(block)
            # Statements with principals belong to trust or resource policies.
            raw = block.blocks("statement")
            own = [s for s, r in zip(statements, raw, strict=True) if not r.get("principals")]
            yield from _permissions(block, own)


def _permissions(block: Block, statements: list[policies.Statement]) -> Iterator[Hit]:
    seen: set[str] = set()

    def hit(rule_id: str, needle: str, title: str | None = None) -> Iterator[Hit]:
        if rule_id not in seen:
            seen.add(rule_id)
            yield Hit(RULES[rule_id], block, block.line_of(needle), title)

    for s in statements:
        if not s.allow or not s.all_resources:
            continue
        if "*" in s.actions or "*:*" in s.actions:
            yield from hit("IAM-001", r'(?i)\baction\w*"?\s*[=:].*"\*(:\*)?"')
            continue
        if s.not_actions:
            yield from hit("IAM-007", r"(?i)not_?action")
        wildcards = [a for a in s.actions if re.fullmatch(r"[\w-]+:\*", a)]
        if wildcards:
            title = f"Policy allows {', '.join(wildcards)} on all resources"
            yield from hit("IAM-002", re.escape(f'"{wildcards[0]}"'), title)
        if not s.has_condition:
            risky = [a for a in s.actions if any(fnmatchcase(e.lower(), a.lower()) for e in ESCALATION)]
            if risky:
                title = f"{risky[0]} on all resources allows privilege escalation"
                yield from hit("IAM-003", re.escape(f'"{risky[0]}"'), title)


def iam_trust(config: Config) -> Iterator[Hit]:
    for block in config.resources("aws_iam_role"):
        for s in policies.attached(config, block, "assume_role_policy"):
            if s.allow and s.public_principal and not s.has_condition:
                line = block.line_of(r"\bassume_role_policy\b")
                yield Hit(RULES["IAM-004"], block, block.line_of(r'Principal"?\s*[=:]', line))
                break


def iam_attachments(config: Config) -> Iterator[Hit]:
    for block in config.resources(
        "aws_iam_role_policy_attachment",
        "aws_iam_user_policy_attachment",
        "aws_iam_group_policy_attachment",
        "aws_iam_policy_attachment",
    ):
        if str(block.get("policy_arn", "")).endswith(":policy/AdministratorAccess"):
            yield Hit(RULES["IAM-005"], block, block.line_of(r"\bpolicy_arn\b"))


def iam_keys(config: Config) -> Iterator[Hit]:
    for block in config.resources("aws_iam_access_key"):
        yield Hit(RULES["IAM-006"], block, block.start)


# Storage

_BLOCK_SETTINGS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")


def _bucket_address(block: Block) -> str | None:
    match = re.search(r"\baws_s3_bucket\.([\w-]+)", str(block.get("bucket", "")))
    return f"aws_s3_bucket.{match.group(1)}" if match else None


def public_buckets(config: Config) -> Iterator[Hit]:
    for block in config.resources("aws_s3_bucket", "aws_s3_bucket_acl"):
        acl = block.get("acl")
        if acl in ("public-read", "public-read-write", "website"):
            title = "Anyone can write to this bucket" if acl == "public-read-write" else None
            related = {a for a in [_bucket_address(block)] if a}
            yield Hit(RULES["STO-001"], block, block.line_of(r"^\s*acl\b"), title, related)

    for block in config.resources("aws_s3_bucket", "aws_s3_bucket_policy"):
        if any(
            s.allow and s.public_principal and not s.has_condition for s in policies.attached(config, block, "policy")
        ):
            line = block.line_of(r"^\s*policy\b")
            related = {a for a in [_bucket_address(block)] if a}
            principal = block.line_of(r'Principal"?\s*[=:]', line)
            yield Hit(RULES["STO-002"], block, principal, related=related)

    guarded: set[tuple[str, str]] = set()
    unclear: set[str] = set()
    for block in config.resources("aws_s3_bucket_public_access_block"):
        address = _bucket_address(block)
        if address:
            guarded.add((block.module, address))
        else:
            unclear.add(block.module)
        off = [n for n in _BLOCK_SETTINGS if not is_true(v := block.get(n, False)) and not is_unknown(v)]
        if off:
            title = f"Public access block leaves {len(off)} of 4 settings off"
            line = block.line_of(rf"^\s*{off[0]}\b")
            yield Hit(RULES["STO-003"], block, line, title, {address} if address else set())
    for block in config.resources("aws_s3_bucket"):
        # A block that names its bucket through a variable may cover any bucket here.
        if (block.module, block.address) not in guarded and block.module not in unclear:
            yield Hit(RULES["STO-003"], block, block.start, "Bucket has no public access block")


def databases_and_disks(config: Config) -> Iterator[Hit]:
    for block in config.resources("aws_db_instance", "aws_rds_cluster_instance", "aws_redshift_cluster"):
        if is_true(block.get("publicly_accessible")):
            yield Hit(RULES["STO-004"], block, block.line_of(r"\bpublicly_accessible\b"))
    encrypted = {
        "aws_db_instance": "storage_encrypted",
        "aws_rds_cluster": "storage_encrypted",
        "aws_ebs_volume": "encrypted",
        "aws_efs_file_system": "encrypted",
    }
    for block in config.resources(*encrypted):
        value = block.get(encrypted[block.type], False)
        # Replicas and restored databases take encryption from their source.
        inherited = block.get("replicate_source_db") or block.get("snapshot_identifier")
        if not is_true(value) and not is_unknown(value) and not inherited:
            code = (
                "encrypted  = true\nkms_key_id = aws_kms_key.example.arn"
                if encrypted[block.type] == "encrypted"
                else None
            )
            yield Hit(RULES["STO-005"], block, block.line_of(rf"^\s*{encrypted[block.type]}\b"), fix_code=code)


# Network


def _port(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _is_world(attrs: dict[str, Any], block: Block) -> bool:
    names = ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6")
    return any(cidr in WORLD for name in names for cidr in as_list(get(attrs, name, block.scope)) if _hashable(cidr))


def _hashable(value: Any) -> bool:
    return isinstance(value, str)


def _ingress(block: Block, attrs: dict[str, Any], opening: int) -> Iterator[Hit]:
    if not _is_world(attrs, block):
        return
    line = block.line_of(r"\b(ipv6_)?cidr_(blocks|ipv[46])\b", opening)
    protocol = str(get(attrs, "protocol", block.scope) or get(attrs, "ip_protocol", block.scope) or "")
    low = _port(get(attrs, "from_port", block.scope))
    high = _port(get(attrs, "to_port", block.scope))

    if protocol in ("-1", "all") or (low is not None and high is not None and low <= 1 and high >= 65535):
        yield Hit(RULES["NET-003"], block, line)
        return
    if protocol in ("icmp", "icmpv6", "1", "58"):
        return
    if low is None or high is None:
        yield Hit(RULES["NET-004"], block, line, "Ports set at deploy time are open to the internet")
        return
    admin = [name for port, name in ADMIN_PORTS.items() if low <= port <= high]
    database = [name for port, name in DATABASE_PORTS.items() if low <= port <= high]
    if admin:
        yield Hit(RULES["NET-001"], block, line, f"{' and '.join(admin)} open to the internet")
    if database:
        yield Hit(RULES["NET-002"], block, line, f"{', '.join(database)} open to the internet")
    if not admin and not database and not (low == high and low in (80, 443)):
        ports = str(low) if low == high else f"{low} to {high}"
        yield Hit(RULES["NET-004"], block, line, f"Port {ports} open to the internet")


def _egress(block: Block, attrs: dict[str, Any], opening: int) -> Iterator[Hit]:
    protocol = str(get(attrs, "protocol", block.scope) or get(attrs, "ip_protocol", block.scope) or "")
    if protocol in ("-1", "all") and _is_world(attrs, block):
        line = block.line_of(r"\b(ipv6_)?cidr_(blocks|ipv[46])\b", opening)
        yield Hit(RULES["NET-005"], block, line)


def security_groups(config: Config) -> Iterator[Hit]:
    for block in config.resources("aws_security_group", "aws_default_security_group"):
        for index, attrs in enumerate(block.blocks("ingress")):
            yield from _ingress(block, attrs, block.nth_block_line("ingress", index))
        for index, attrs in enumerate(block.blocks("egress")):
            yield from _egress(block, attrs, block.nth_block_line("egress", index))
    for block in config.resources("aws_security_group_rule"):
        check = _ingress if block.get("type") == "ingress" else _egress
        yield from check(block, block.attrs, block.start)
    for block in config.resources("aws_vpc_security_group_ingress_rule"):
        yield from _ingress(block, block.attrs, block.start)
    for block in config.resources("aws_vpc_security_group_egress_rule"):
        yield from _egress(block, block.attrs, block.start)


def instances(config: Config) -> Iterator[Hit]:
    for block in config.resources("aws_instance"):
        if is_true(block.get("associate_public_ip_address")):
            yield Hit(RULES["NET-006"], block, block.line_of(r"\bassociate_public_ip_address\b"))
    for block in config.resources("aws_instance", "aws_launch_template"):
        options = block.blocks("metadata_options")
        tokens = get(options[0], "http_tokens", block.scope) if options else None
        endpoint = get(options[0], "http_endpoint", block.scope) if options else None
        if tokens != "required" and endpoint != "disabled" and not is_unknown(tokens):
            line = block.line_of(r"\bhttp_tokens\b") if options else block.start
            yield Hit(RULES["SEC-002"], block, line)


def listeners(config: Config) -> Iterator[Hit]:
    for block in config.resources("aws_lb_listener", "aws_alb_listener"):
        # Without a certificate the provider defaults an ALB listener to HTTP.
        if block.get("protocol") != "HTTP":
            continue
        actions = block.blocks("default_action")
        if actions and all(get(a, "type", block.scope) == "redirect" for a in actions):
            continue
        match = re.search(r"\b(aws_a?lb)\.([\w-]+)", str(block.get("load_balancer_arn", "")))
        related = {f"{match.group(1)}.{match.group(2)}"} if match else set()
        yield Hit(RULES["NET-007"], block, block.line_of(r"^\s*protocol\b"), related=related)


# Secrets

_SECRET_NAMES = ("password", "master_password", "admin_password", "secret_key", "auth_token", "secret_string")


def hardcoded_credentials(config: Config) -> Iterator[Hit]:
    for block in config.blocks:
        found = False
        for name in _SECRET_NAMES:
            raw = block.attrs.get(name)
            literal = block.get(name)
            if raw and isinstance(literal, str) and literal and not is_unknown(literal):
                managed = block.type in ("aws_db_instance", "aws_rds_cluster")
                title = "Database password is written in the code" if managed else None
                line = block.line_of(rf"^\s*{name}\b")
                yield Hit(RULES["SEC-001"], block, line, title, fix_code=None if managed else "")
                found = True
        if found:
            continue
        for number in range(block.start, block.end + 1):
            if ACCESS_KEY.search(block.source[number - 1]):
                yield Hit(RULES["SEC-001"], block, number, "AWS access key is written in the code", fix_code="")
                break
