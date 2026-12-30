variable "region" {
  type    = string
  default = "us-east-1"
}

variable "admin_cidrs" {
  description = "Networks allowed to reach the bastion over SSH"
  type        = list(string)
  default     = ["0.0.0.0/0"]
}
