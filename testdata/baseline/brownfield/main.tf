resource "aws_ebs_volume" "legacy" {
  availability_zone = "us-east-1a"
  size              = 20
  encrypted         = false
}

resource "aws_s3_bucket" "shared" {
  bucket = "legacy-root-bucket"
}
