# AWS sandbox

A small, corrected setup that can be applied to a real AWS account to show that what the scanner approves is also what AWS ends up with. The insecure sample is for scanning only. Never apply it.

**Status: not yet applied to a real AWS account.** The scripts were tested against [moto](https://github.com/getmoto/moto), a local imitation of AWS.

## What it creates and what it costs

| Resource | Charge |
| --- | --- |
| VPC, private subnet, route table, two security groups | None |
| S3 gateway endpoint | [None](https://aws.amazon.com/vpc/pricing/) |
| IAM role with access to one folder of one bucket | None |
| Empty S3 bucket | [$0.005 per 1,000 write or list requests, $0.023 per GB a month](https://aws.amazon.com/s3/pricing/) |

One run makes at most a few hundred requests, so it uses less than one cent. There is no machine, database, load balancer, NAT gateway, public address or KMS key. `sandbox.sh` stops if a plan contains a type that is not on its list of free ones. Prices are for us-east-1, checked on December 30, 2026.

## Run it

The easiest place is [AWS CloudShell](https://console.aws.amazon.com/cloudshell/home?region=us-east-1), a terminal inside the AWS console. It has [no charge of its own](https://aws.amazon.com/cloudshell/faqs/) and is already signed in, so you do not need to create access keys. Keep the region on us-east-1.

```sh
git clone https://github.com/GauthamiNP/Cloud-Infrastructure-Security-Scanner.git
cd Cloud-Infrastructure-Security-Scanner/sandbox
./sandbox.sh check    # your plan and remaining credits, changes nothing
./sandbox.sh plan     # what would be created, changes nothing
./sandbox.sh up       # creates it, after you type yes
./sandbox.sh verify   # compares AWS with the code
./sandbox.sh down     # deletes it, after you type yes, and looks for leftovers
```

Run all five in one sitting. Terraform records what it created in `terraform.tfstate` in this folder, and `down` needs that file. If it is lost, delete everything tagged `Project = tfscan-sandbox` in the console.

## What `verify` checks

- Terraform finds no difference between the code and AWS.
- **Storage:** public access is blocked, an anonymous request gets 403, encryption and versioning are on, ACLs are off.
- **Network:** the default security group is empty, the app group accepts HTTPS from inside the VPC and can only reach S3, and there is no internet gateway or running machine.
- **Permissions:** the role can read its own folder. It cannot read anything else, delete objects, change the bucket policy or pass roles. The [IAM policy simulator](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html) answers these.

## Evidence

Each step writes to `evidence/`: `credits.txt`, `1-plan.txt`, `2-verify.md` and `3-cleanup.md`. Account numbers and resource IDs are removed, but read the files before you publish them. AWS can take a day to show usage in the credit balance, so run `check` again the next day for the final number.

## Accepted findings

Six Checkov checks are skipped, each with its reason next to the resource: bucket access logs, replication, a customer managed KMS key, event notifications, an unattached security group and VPC flow logs. They would add cost or have nothing to act on in an empty sandbox.
