resource "aws_instance" "old" {
  ami                         = "ami-1"
  instance_type               = "t3.micro"
  associate_public_ip_address = true
}

resource "aws_instance" "good" {
  ami           = "ami-1"
  instance_type = "t3.micro"

  metadata_options {
    http_tokens = "required"
  }
}

resource "aws_launch_template" "optional_tokens" {
  image_id = "ami-1"

  metadata_options {
    http_tokens = "optional"
  }
}

# The password sits in a start-up script
resource "aws_instance" "user_data" {
  ami           = "ami-1"
  instance_type = "t3.micro"
  user_data     = "export DB_PASSWORD=hunter2-example"

  metadata_options {
    http_tokens = "required"
  }
}

resource "aws_secretsmanager_secret_version" "literal" {
  secret_id     = "app"
  secret_string = "hunter2-example"
}

variable "db_password" {
  type      = string
  sensitive = true
}

resource "aws_secretsmanager_secret_version" "from_variable" {
  secret_id     = "app"
  secret_string = var.db_password
}
