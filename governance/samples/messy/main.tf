# Synthetic demo only. This intentionally fake key is not a real credential.
provider "aws" {
  region     = "eu-west-1"
  access_key = "AKIAFAKEDEMO000000000"
}

resource "aws_s3_bucket" "public_uploads" {
  bucket = "governance-demo-public-uploads"
  acl    = "public-read"
}

resource "aws_security_group" "administration" {
  name        = "governance-demo-admin"
  description = "Intentionally unsafe demo ingress"
  ingress {
    protocol    = "tcp"
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    protocol    = "tcp"
    from_port   = 3389
    to_port     = 3389
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "application" {
  allocated_storage   = 20
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  username            = "demo"
  password            = "fake-demo-password-not-for-use"
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_iam_policy" "overprivileged" {
  name = "governance-demo-overprivileged"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
