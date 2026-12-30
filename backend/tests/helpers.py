from pathlib import Path

from app.models import SourceFile
from app.scanner import parser, rules

SAMPLES = Path(__file__).resolve().parents[2] / "samples"


def hits(code: str, **more: str) -> dict[str, list]:
    """Run only the custom rules on some Terraform code, grouped by rule."""
    files = [SourceFile(path="main.tf", content=code)]
    files += [SourceFile(path=name.replace("__", "/").replace("_dot_", "."), content=c) for name, c in more.items()]
    config = parser.parse(files)
    assert not config.errors
    found: dict[str, list] = {}
    for hit in rules.run(config):
        found.setdefault(hit.rule.id, []).append(hit)
    return found


def security_group(port_from: object, port_to: object, cidr: str = '["0.0.0.0/0"]', protocol: str = "tcp") -> str:
    return f"""
resource "aws_security_group" "x" {{
  ingress {{
    from_port   = {port_from}
    to_port     = {port_to}
    protocol    = "{protocol}"
    cidr_blocks = {cidr}
  }}
}}
"""


def policy(statement: str) -> str:
    return f"""
resource "aws_iam_policy" "x" {{
  policy = jsonencode({{
    Version   = "2012-10-17"
    Statement = [{{ {statement} }}]
  }})
}}
"""
