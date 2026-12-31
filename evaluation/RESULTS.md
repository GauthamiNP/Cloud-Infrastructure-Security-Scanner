# Precision and recall of the custom rules

Measured on 122 resources with 50 labeled problems. Written by `python -m app.evaluate --write`.

| Area | Found correctly | False alarms | Missed | Precision | Recall |
| --- | --- | --- | --- | --- | --- |
| IAM | 12 | 0 | 1 | 100% | 92% |
| Storage | 13 | 1 | 1 | 93% | 93% |
| Network | 13 | 1 | 3 | 93% | 81% |
| Secrets | 6 | 0 | 1 | 100% | 86% |
| **All** | 44 | 2 | 6 | 96% | 88% |

## False alarms

- `aws_security_group.disabled` in `evaluation/cases`: Remote admin port is open to the internet (NET-001)
- `aws_s3_bucket.covered` in `evaluation/cases/account_block`: Bucket does not fully block public access (STO-003)

## Missed

- `aws_iam_role.weak_condition` in `evaluation/cases`: Role can be assumed by any AWS account (IAM-004)
- `aws_instance.user_data` in `evaluation/cases`: Credential is written in the code (SEC-001)
- `aws_security_group.function_call` in `evaluation/cases`: Remote admin port is open to the internet (NET-001)
- `aws_security_group.split_range` in `evaluation/cases`: Remote admin port is open to the internet (NET-001)
- `aws_security_group.ssh` in `evaluation/cases/module`: Remote admin port is open to the internet (NET-001)
- `aws_instance.app` in `samples/insecure`: Data is not encrypted at rest (STO-005)
