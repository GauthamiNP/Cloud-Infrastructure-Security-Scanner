resource "aws_s3_bucket" "public_acl" {
  bucket = "public-acl"
  acl    = "public-read"
}

resource "aws_s3_bucket" "open_policy" {
  bucket = "open-policy"
}

resource "aws_s3_bucket_public_access_block" "open_policy" {
  bucket                  = aws_s3_bucket.open_policy.id
  block_public_acls       = true
  block_public_policy     = false
  ignore_public_acls      = true
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "open_policy" {
  bucket = aws_s3_bucket.open_policy.id
  policy = jsonencode({
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::open-policy/*"
    }]
  })
}

resource "aws_s3_bucket" "private" {
  bucket = "private"
}

resource "aws_s3_bucket_public_access_block" "private" {
  bucket                  = aws_s3_bucket.private.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Open to everyone in the policy, but only through one VPC endpoint
resource "aws_s3_bucket_policy" "private" {
  bucket = aws_s3_bucket.private.id
  policy = jsonencode({
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::private/*"
      Condition = { StringEquals = { "aws:SourceVpce" = "vpce-1" } }
    }]
  })
}

resource "aws_db_instance" "public" {
  engine              = "mysql"
  instance_class      = "db.t4g.micro"
  username            = "root"
  password            = "hunter2-example"
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_db_instance" "private" {
  engine                      = "mysql"
  instance_class              = "db.t4g.micro"
  username                    = "root"
  manage_master_user_password = true
  storage_encrypted           = true
}

resource "aws_ebs_volume" "plain" {
  availability_zone = "us-east-1a"
  size              = 10
}

resource "aws_efs_file_system" "encrypted" {
  encrypted = true
}
