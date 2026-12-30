"""Severity, category and advice for Checkov checks.

The open source version of Checkov does not publish severities: they need a paid
platform key. The ratings here are this project's own.
"""

from __future__ import annotations

from ..models import Category, Severity

C, H, M, L, I = "critical", "high", "medium", "low", "info"

# check number: (severity, category, plain title, what to do)
_AWS: dict[str, tuple[Severity, Category, str, str]] = {
    "CKV_AWS_2": (M, "network", "Load balancer listener does not use HTTPS", 'Set protocol to "HTTPS" and add a certificate.'),
    "CKV_AWS_3": (H, "storage", "EBS volume is not encrypted", "Set encrypted = true."),
    "CKV_AWS_7": (L, "storage", "KMS key does not rotate", "Set enable_key_rotation = true."),
    "CKV_AWS_8": (M, "storage", "Instance disks are not encrypted", "Set encrypted = true on root_block_device and ebs_block_device."),
    "CKV_AWS_16": (H, "storage", "Database is not encrypted at rest", "Set storage_encrypted = true."),
    "CKV_AWS_17": (C, "storage", "Database is reachable from the internet", "Set publicly_accessible = false."),
    "CKV_AWS_18": (L, "logging", "Bucket access is not logged", "Add an aws_s3_bucket_logging resource that writes to a separate log bucket."),
    "CKV_AWS_19": (M, "storage", "Bucket is not encrypted", "Add a server side encryption configuration."),
    "CKV_AWS_20": (C, "storage", "Bucket ACL allows public reads", 'Remove the ACL or set it to "private".'),
    "CKV_AWS_21": (L, "resilience", "Bucket versioning is off", "Enable versioning, so that overwritten or deleted objects can be restored."),
    "CKV_AWS_23": (I, "network", "Security group or rule has no description", "Describe what each rule is for, so that stale rules are easy to spot."),
    "CKV_AWS_24": (C, "network", "SSH is open to the internet", "Limit port 22 to your own network."),
    "CKV_AWS_25": (C, "network", "RDP is open to the internet", "Limit port 3389 to your own network."),
    "CKV_AWS_40": (L, "iam", "Policy is attached directly to a user", "Attach policies to groups or roles instead."),
    "CKV_AWS_41": (C, "secrets", "AWS keys are written in the provider", "Remove the keys and use a role or environment credentials."),
    "CKV_AWS_45": (C, "secrets", "Secret is written in Lambda environment variables", "Load it from Secrets Manager when the function runs."),
    "CKV_AWS_46": (C, "secrets", "Secret is written in EC2 user data", "Load it from Secrets Manager when the instance starts."),
    "CKV_AWS_50": (I, "logging", "Lambda tracing is off", 'Add tracing_config with mode = "Active".'),
    "CKV_AWS_53": (H, "storage", "Bucket can be given public ACLs", "Set block_public_acls = true."),
    "CKV_AWS_54": (H, "storage", "Bucket can be given a public policy", "Set block_public_policy = true."),
    "CKV_AWS_55": (H, "storage", "Bucket honours public ACLs", "Set ignore_public_acls = true."),
    "CKV_AWS_56": (H, "storage", "Bucket does not restrict public policies", "Set restrict_public_buckets = true."),
    "CKV_AWS_57": (C, "storage", "Bucket ACL allows public writes", 'Remove the ACL or set it to "private".'),
    "CKV_AWS_60": (H, "iam", "Role trust policy is too broad", "Name the principals that may assume the role."),
    "CKV_AWS_61": (H, "iam", "Role trusts every principal in an account", "Name specific roles rather than the whole account."),
    "CKV_AWS_62": (C, "iam", "Policy grants full administrator access", "List the actions and resources that are needed."),
    "CKV_AWS_63": (H, "iam", 'Policy allows action "*"', "List the actions that are needed."),
    "CKV_AWS_65": (L, "logging", "ECS container insights are off", "Enable the containerInsights cluster setting."),
    "CKV_AWS_70": (C, "storage", "Bucket policy allows any principal", "Name the accounts or roles that need access."),
    "CKV_AWS_79": (M, "secrets", "Instance allows the old metadata service", 'Set http_tokens = "required" in metadata_options.'),
    "CKV_AWS_88": (M, "network", "Instance has a public IP address", "Set associate_public_ip_address = false."),
    "CKV_AWS_91": (L, "logging", "Load balancer access is not logged", "Add an access_logs block that writes to a log bucket."),
    "CKV_AWS_96": (H, "storage", "Database cluster is not encrypted", "Set storage_encrypted = true."),
    "CKV_AWS_103": (M, "network", "Load balancer accepts old TLS versions", "Use a TLS 1.2 or newer ssl_policy."),
    "CKV_AWS_108": (H, "iam", "Policy allows data to be copied out", "Limit read actions to named resources."),
    "CKV_AWS_109": (H, "iam", "Policy allows permission changes without limits", "Limit permission actions to named resources."),
    "CKV_AWS_110": (H, "iam", "Policy allows privilege escalation", "Limit IAM actions to named roles."),
    "CKV_AWS_111": (M, "iam", "Policy allows writes without limits", "Limit write actions to named resources."),
    "CKV_AWS_115": (I, "resilience", "Lambda has no concurrency limit", "Set reserved_concurrent_executions."),
    "CKV_AWS_116": (I, "resilience", "Lambda has no dead letter queue", "Add a dead_letter_config block."),
    "CKV_AWS_117": (I, "network", "Lambda runs outside a VPC", "Add a vpc_config block if the function uses private resources."),
    "CKV_AWS_118": (L, "logging", "Database enhanced monitoring is off", "Set monitoring_interval and monitoring_role_arn."),
    "CKV_AWS_126": (I, "logging", "Detailed instance monitoring is off", "Set monitoring = true."),
    "CKV_AWS_129": (L, "logging", "Database logs are not exported", "Set enabled_cloudwatch_logs_exports."),
    "CKV_AWS_130": (M, "network", "Subnet gives every instance a public IP", "Set map_public_ip_on_launch = false."),
    "CKV_AWS_131": (L, "network", "Load balancer passes on invalid headers", "Set drop_invalid_header_fields = true."),
    "CKV_AWS_135": (I, "other", "Instance is not EBS optimized", "Set ebs_optimized = true. This affects performance, not security."),
    "CKV_AWS_144": (I, "resilience", "Bucket is not replicated to another region", "Add replication if the data must survive the loss of a region."),
    "CKV_AWS_145": (L, "storage", "Bucket does not use a KMS key", 'Set sse_algorithm = "aws:kms" to control and audit who can decrypt.'),
    "CKV_AWS_150": (L, "resilience", "Load balancer can be deleted by mistake", "Set enable_deletion_protection = true."),
    "CKV_AWS_157": (I, "resilience", "Database runs in one availability zone", "Set multi_az = true for production."),
    "CKV_AWS_161": (L, "iam", "Database does not use IAM logins", "Set iam_database_authentication_enabled = true."),
    "CKV_AWS_226": (L, "resilience", "Database skips minor security updates", "Set auto_minor_version_upgrade = true."),
    "CKV_AWS_260": (I, "network", "Port 80 is open to the internet", "Keep it only if it redirects to HTTPS."),
    "CKV_AWS_261": (I, "resilience", "Target group has no health check", "Add a health_check block."),
    "CKV_AWS_273": (L, "iam", "Access uses an IAM user", "Use IAM Identity Center for people and roles for software."),
    "CKV_AWS_274": (C, "iam", "AdministratorAccess is attached", "Attach a policy written for this workload."),
    "CKV_AWS_277": (C, "network", "All ports are open to the internet", "Allow only the ports and sources that are needed."),
    "CKV_AWS_286": (H, "iam", "Policy allows privilege escalation", "Limit IAM actions to named roles."),
    "CKV_AWS_287": (H, "iam", "Policy can expose credentials", "Remove actions that return credentials, or limit their resources."),
    "CKV_AWS_288": (H, "iam", "Policy allows data to be copied out", "Limit read actions to named resources."),
    "CKV_AWS_289": (H, "iam", "Policy allows permission changes without limits", "Limit permission actions to named resources."),
    "CKV_AWS_290": (M, "iam", "Policy allows writes without limits", "Limit write actions to named resources."),
    "CKV_AWS_293": (L, "resilience", "Database can be deleted by mistake", "Set deletion_protection = true."),
    "CKV_AWS_353": (I, "logging", "Database performance insights are off", "Set performance_insights_enabled = true."),
    "CKV_AWS_355": (M, "iam", 'Policy applies to resource "*"', "Name the resources each action needs."),
    "CKV_AWS_356": (M, "iam", 'Policy applies to resource "*"', "Name the resources each action needs."),
    "CKV_AWS_378": (L, "network", "Load balancer talks to targets over HTTP", 'Set the target group protocol to "HTTPS".'),
    "CKV_AWS_382": (L, "network", "Outbound traffic is unrestricted", "Allow only the destinations and ports that are used."),
    "CKV2_AWS_5": (I, "network", "Security group is not attached to anything", "Attach it or remove it."),
    "CKV2_AWS_6": (H, "storage", "Bucket has no public access block", "Add a public access block with all four settings on."),
    "CKV2_AWS_11": (M, "logging", "VPC has no flow logs", "Add an aws_flow_log resource, so that network activity can be investigated."),
    "CKV2_AWS_12": (L, "network", "Default security group is not locked", "Add an aws_default_security_group with no rules."),
    "CKV2_AWS_20": (M, "network", "Load balancer does not redirect HTTP to HTTPS", "Add a redirect action to the HTTP listener."),
    "CKV2_AWS_28": (L, "network", "Public load balancer has no web firewall", "Attach a WAF web ACL with aws_wafv2_web_acl_association."),
    "CKV2_AWS_30": (I, "logging", "Postgres query logging is off", "Set log_statement and log_min_duration_statement in a parameter group."),
    "CKV2_AWS_40": (C, "iam", "Policy grants full IAM control", "List the IAM actions that are needed."),
    "CKV2_AWS_41": (L, "iam", "Instance has no IAM role", "Attach an instance profile, so that keys are never stored on the machine."),
    "CKV2_AWS_60": (I, "resilience", "Database snapshots do not keep tags", "Set copy_tags_to_snapshot = true."),
    "CKV2_AWS_61": (I, "resilience", "Bucket has no lifecycle rules", "Add lifecycle rules to expire data that is no longer needed."),
    "CKV2_AWS_62": (I, "logging", "Bucket sends no event notifications", "Add notifications only if something should react to new objects."),
    "CKV2_AWS_64": (L, "iam", "KMS key has no explicit policy", "Set a key policy that names who may use and manage the key."),
    "CKV2_AWS_65": (L, "storage", "Bucket still uses ACLs", 'Set object_ownership = "BucketOwnerEnforced".'),
}  # fmt: skip

_CATEGORY_BY_TYPE: tuple[tuple[str, Category], ...] = (
    ("aws_iam", "iam"),
    ("aws_kms", "iam"),
    ("aws_s3", "storage"),
    ("aws_db", "storage"),
    ("aws_rds", "storage"),
    ("aws_ebs", "storage"),
    ("aws_efs", "storage"),
    ("aws_dynamodb", "storage"),
    ("aws_security_group", "network"),
    ("aws_vpc", "network"),
    ("aws_lb", "network"),
    ("aws_alb", "network"),
    ("aws_elb", "network"),
    ("aws_network", "network"),
    ("aws_subnet", "network"),
    ("aws_cloudtrail", "logging"),
    ("aws_cloudwatch", "logging"),
)


def describe(check_id: str, check_name: str, resource: str) -> tuple[Severity, Category, str, str]:
    known = _AWS.get(check_id)
    if known:
        return known
    text = check_name.lower()
    severity: Severity
    if any(word in text for word in ("hard coded", "hard-coded", "hardcoded", "secret")):
        severity = "high"
    elif any(word in text for word in ("public", "0.0.0.0", "privilege", "any principal")):
        severity = "high"
    elif any(word in text for word in ("encrypt", "tls", "https", "ssl", "authenticat", "authoriz")):
        severity = "medium"
    else:
        severity = "low"
    type_ = resource.removeprefix("data.")
    category = next((c for prefix, c in _CATEGORY_BY_TYPE if type_.startswith(prefix)), "other")
    return (
        severity,
        category,
        check_name.rstrip("."),
        f"Change the resource so that this holds: {check_name.rstrip('.')}.",
    )
