variable "region" {
  type    = string
  default = "us-east-1"
}

variable "admin_cidrs" {
  description = "Networks allowed to reach the bastion over SSH"
  type        = list(string)
  default     = ["10.20.0.0/16"]
}

variable "certificate_arn" {
  description = "ACM certificate for the public load balancer"
  type        = string
}

variable "deploy_role_arn" {
  description = "CI role that is allowed to assume the deploy role"
  type        = string
}
