import pytest

from .helpers import hits, policy, security_group

# Network


@pytest.mark.parametrize(
    ("low", "high", "protocol", "expected"),
    [
        (22, 22, "tcp", {"NET-001"}),
        (3389, 3389, "tcp", {"NET-001"}),
        (20, 25, "tcp", {"NET-001"}),
        (5432, 5432, "tcp", {"NET-002"}),
        (3000, 4000, "tcp", {"NET-001", "NET-002"}),
        (0, 0, "-1", {"NET-003"}),
        (0, 65535, "tcp", {"NET-003"}),
        (8080, 8080, "tcp", {"NET-004"}),
        (80, 80, "tcp", set()),
        (443, 443, "tcp", set()),
        (8, 0, "icmp", set()),
    ],
)
def test_ports_open_to_the_world(low, high, protocol, expected):
    assert set(hits(security_group(low, high, protocol=protocol))) == expected


def test_private_source_is_fine():
    assert not hits(security_group(22, 22, cidr='["10.0.0.0/8"]'))


def test_variable_default_is_followed_and_tfvars_win():
    code = security_group(22, 22, cidr="var.cidrs") + 'variable "cidrs" { default = ["0.0.0.0/0"] }'
    assert set(hits(code)) == {"NET-001"}
    assert not hits(code, terraform_dot_tfvars='cidrs = ["10.0.0.0/8"]')
    # Terraform only reads this file when it is named on the command line.
    assert set(hits(code, prod_dot_tfvars='cidrs = ["10.0.0.0/8"]')) == {"NET-001"}


def test_locals_are_followed():
    code = security_group(22, 22, cidr="[local.anywhere]") + 'locals { anywhere = "0.0.0.0/0" }'
    assert set(hits(code)) == {"NET-001"}


def test_variables_do_not_leak_between_modules():
    other = 'variable "cidrs" { default = ["0.0.0.0/0"] }'
    code = security_group(22, 22, cidr="var.cidrs") + 'variable "cidrs" { type = list(string) }'
    assert not hits(code, other__main_dot_tf=other)


def test_ipv6_and_separate_rule_resources():
    assert set(
        hits("""
resource "aws_vpc_security_group_ingress_rule" "x" {
  cidr_ipv6   = "::/0"
  from_port   = 22
  to_port     = 22
  ip_protocol = "tcp"
}
""")
    ) == {"NET-001"}


def test_line_points_at_the_open_rule_not_the_first_one():
    code = """resource "aws_security_group" "x" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
    assert hits(code)["NET-001"][0].line == 12


def test_dynamic_ingress_with_unknown_ports():
    found = hits("""
resource "aws_security_group" "x" {
  dynamic "ingress" {
    for_each = var.ports
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}
""")
    assert set(found) == {"NET-004"}


def test_http_listener_may_redirect():
    listener = 'resource "aws_lb_listener" "x" {{\n protocol = "HTTP"\n default_action {{ type = "{}" }}\n}}'
    assert set(hits(listener.format("forward"))) == {"NET-007"}
    assert not hits(listener.format("redirect"))


# IAM


@pytest.mark.parametrize(
    ("statement", "expected"),
    [
        ('Effect = "Allow", Action = "*", Resource = "*"', {"IAM-001"}),
        ('Effect = "Allow", Action = ["s3:*"], Resource = "*"', {"IAM-002"}),
        ('Effect = "Allow", Action = ["iam:PassRole"], Resource = ["*"]', {"IAM-003"}),
        ('Effect = "Allow", Action = ["iam:*"], Resource = "*"', {"IAM-002", "IAM-003"}),
        ('Effect = "Allow", Action = ["iam:Put*"], Resource = "*"', {"IAM-003"}),
        ('Effect = "Allow", NotAction = ["iam:*"], Resource = "*"', {"IAM-007"}),
        ('Effect = "Deny", Action = "*", Resource = "*"', set()),
        ('Effect = "Allow", Action = ["s3:*"], Resource = "arn:aws:s3:::mine/*"', set()),
        ('Effect = "Allow", Action = ["ec2:DescribeInstances"], Resource = "*"', set()),
        (
            'Effect = "Allow", Action = "iam:PassRole", Resource = "*", '
            'Condition = { StringEquals = { "iam:PassedToService" = "ec2.amazonaws.com" } }',
            set(),
        ),
    ],
)
def test_policy_statements(statement, expected):
    assert set(hits(policy(statement))) == expected


def test_heredoc_policy():
    code = """
resource "aws_iam_role_policy" "x" {
  policy = <<EOF
{"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}
EOF
}
"""
    assert set(hits(code)) == {"IAM-001"}


def test_policy_document_is_reported_once_where_it_is_written():
    found = hits("""
data "aws_iam_policy_document" "x" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}
resource "aws_iam_policy" "x" { policy = data.aws_iam_policy_document.x.json }
""")
    assert [h.block.address for h in found["IAM-001"]] == ["data.aws_iam_policy_document.x"]


@pytest.mark.parametrize(
    ("principal", "extra", "flagged"),
    [
        ('"*"', "", True),
        ('{ AWS = ["*"] }', "", True),
        ('{ Service = "ec2.amazonaws.com" }', "", False),
        ('"*"', ', Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-1" } }', False),
    ],
)
def test_trust_policy(principal, extra, flagged):
    code = f"""
resource "aws_iam_role" "x" {{
  assume_role_policy = jsonencode({{
    Statement = [{{ Effect = "Allow", Action = "sts:AssumeRole", Principal = {principal}{extra} }}]
  }})
}}
"""
    assert ("IAM-004" in hits(code)) is flagged


def test_trust_policy_through_a_data_source():
    found = hits("""
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
  }
}
resource "aws_iam_role" "x" { assume_role_policy = data.aws_iam_policy_document.trust.json }
""")
    assert set(found) == {"IAM-004"}


# Storage

LOCKED = """
resource "aws_s3_bucket_public_access_block" "x" {
  bucket                  = aws_s3_bucket.x.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
"""


def test_bucket_needs_a_public_access_block():
    bucket = 'resource "aws_s3_bucket" "x" {}\n'
    assert set(hits(bucket)) == {"STO-003"}
    assert not hits(bucket + LOCKED)
    assert set(hits(bucket + LOCKED.replace("ignore_public_acls      = true", ""))) == {"STO-003"}


@pytest.mark.parametrize(("acl", "flagged"), [("public-read", True), ("public-read-write", True), ("private", False)])
def test_public_acl(acl, flagged):
    assert ("STO-001" in hits(f'resource "aws_s3_bucket_acl" "x" {{ acl = "{acl}" }}')) is flagged


def test_database():
    code = 'resource "aws_db_instance" "x" {{ publicly_accessible = {}\n storage_encrypted = {} }}'
    assert set(hits(code.format("true", "false"))) == {"STO-004", "STO-005"}
    assert not hits(code.format("false", "true"))
    assert not hits(code.format("var.public", "var.encrypted"))


# Secrets


def test_literal_password_is_reported_and_masked():
    found = hits('resource "aws_db_instance" "x" {\n storage_encrypted = true\n password = "hunter2-prod"\n}')
    finding = found["SEC-001"][0].finding()
    assert finding.line == 3
    assert "hunter2" not in finding.model_dump_json()


def test_password_from_a_variable_is_fine():
    assert not hits('resource "aws_db_instance" "x" {\n storage_encrypted = true\n password = var.password\n}')


def test_access_key_in_provider():
    key = "AKIA" + "ABCDEFGHIJKLMNOP"
    found = hits(f'provider "aws" {{\n access_key = "{key}"\n}}')
    assert key not in found["SEC-001"][0].finding().model_dump_json()


@pytest.mark.parametrize(
    ("options", "flagged"),
    [
        ("", True),
        ('metadata_options { http_tokens = "optional" }', True),
        ('metadata_options { http_tokens = "required" }', False),
        ('metadata_options { http_endpoint = "disabled" }', False),
    ],
)
def test_metadata_service(options, flagged):
    assert ("SEC-002" in hits(f'resource "aws_instance" "x" {{\n {options}\n}}')) is flagged
