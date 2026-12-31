#!/usr/bin/env bash
# Runs the AWS sandbox: ./sandbox.sh check | plan | up | verify | down
set -euo pipefail
cd "$(dirname "$0")"

TERRAFORM_VERSION=1.17.3
WORK="${TMPDIR:-/tmp}/tfscan-sandbox"
# The AWS provider is about 800 MB and CloudShell keeps only 1 GB in the home folder.
export TF_DATA_DIR="$WORK/data" TF_IN_AUTOMATION=1 AWS_PAGER="" TF_CLI_ARGS="-no-color"
export PATH="$WORK/bin:$PATH"
umask 077
mkdir -p "$WORK/bin" evidence

need_terraform() {
  command -v terraform > /dev/null && return
  local os arch file url
  os=$(uname -s | tr '[:upper:]' '[:lower:]')
  arch=$(uname -m)
  case "$arch" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
  file="terraform_${TERRAFORM_VERSION}_${os}_${arch}.zip"
  url="https://releases.hashicorp.com/terraform/$TERRAFORM_VERSION"
  echo "Downloading Terraform $TERRAFORM_VERSION"
  (
    cd "$WORK"
    curl -fsSLO "$url/$file"
    curl -fsSL "$url/terraform_${TERRAFORM_VERSION}_SHA256SUMS" | grep " $file\$" > sums
    if command -v sha256sum > /dev/null; then sha256sum -c sums; else shasum -a 256 -c sums; fi
    unzip -oq "$file" terraform -d bin
    rm "$file"
  )
}

plan() {
  need_terraform
  terraform init -input=false > "$WORK/init.log" || { cat "$WORK/init.log"; exit 1; }
  terraform validate
  terraform plan -input=false -out="$WORK/tfplan" > /dev/null
  terraform show -json "$WORK/tfplan" | python3 verify.py plan
  terraform show -no-color "$WORK/tfplan" | python3 verify.py redact > evidence/1-plan.txt
  echo "The full plan is in evidence/1-plan.txt"
}

confirm() {
  read -r -p "$1 Type yes to continue: " answer
  [ "$answer" = yes ] || { echo "Stopped. Nothing was changed."; exit 1; }
}

case "${1:-}" in
  check)
    python3 verify.py account
    ;;
  plan)
    plan
    ;;
  up)
    python3 verify.py account
    plan
    confirm "This creates the resources above in your AWS account."
    terraform apply -input=false "$WORK/tfplan"
    echo "Next: ./sandbox.sh verify, and ./sandbox.sh down when you are finished."
    ;;
  verify)
    need_terraform
    terraform init -input=false > /dev/null
    # Exit code 2 means that AWS and the code differ.
    drift=0
    terraform plan -input=false -detailed-exitcode > "$WORK/drift.log" || drift=$?
    [ "$drift" != 1 ] || { cat "$WORK/drift.log"; exit 1; }
    terraform output -json > "$WORK/outputs.json"
    python3 verify.py live "$WORK/outputs.json" "$drift"
    ;;
  down)
    need_terraform
    terraform init -input=false > /dev/null
    confirm "This deletes the sandbox, including everything in its bucket."
    terraform destroy -input=false -auto-approve
    python3 verify.py gone
    ;;
  *)
    echo "Usage: ./sandbox.sh check | plan | up | verify | down" >&2
    exit 2
    ;;
esac
