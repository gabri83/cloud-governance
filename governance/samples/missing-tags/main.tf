provider "aws" {
  region = "eu-west-1"
}

resource "aws_ebs_volume" "application" {
  availability_zone = "eu-west-1a"
  size              = 20
  encrypted         = true
  tags = {
    Project = "governance-demo"
  }
}
