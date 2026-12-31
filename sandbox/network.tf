# There is no internet gateway, NAT gateway or public address, so nothing here
# can be reached from the internet and nothing here is billed by the hour.
resource "aws_vpc" "sandbox" {
  # checkov:skip=CKV2_AWS_11: No machine runs here, so there is no traffic to log.
  cidr_block = "10.42.0.0/24"

  tags = { Name = local.name }
}

# Lock the default group so nothing can rely on it
resource "aws_default_security_group" "sandbox" {
  vpc_id = aws_vpc.sandbox.id
}

resource "aws_subnet" "private" {
  vpc_id     = aws_vpc.sandbox.id
  cidr_block = "10.42.0.0/26"

  tags = { Name = "${local.name}-private" }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.sandbox.id
}

resource "aws_route_table_association" "private" {
  subnet_id      = aws_subnet.private.id
  route_table_id = aws_route_table.private.id
}

# A gateway endpoint is free. An interface endpoint is not.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.sandbox.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = ["s3:GetObject", "s3:PutObject"]
      Resource  = "${aws_s3_bucket.data.arn}/app/*"
    }]
  })
}

resource "aws_security_group" "app" {
  # checkov:skip=CKV2_AWS_5: The group is checked on its own. No machine is started.
  name        = "${local.name}-app"
  description = "App servers: HTTPS inside the VPC, and out to S3 only"
  vpc_id      = aws_vpc.sandbox.id

  ingress {
    description = "HTTPS from inside the VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.sandbox.cidr_block]
  }

  egress {
    description     = "S3 through the gateway endpoint"
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    prefix_list_ids = [aws_vpc_endpoint.s3.prefix_list_id]
  }
}
