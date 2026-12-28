# Tier 3 Cloud Terraform fixture (IMDSv1 optional, public S3 bucket, static IAM key)
resource "aws_instance" "k8s_worker" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "m7i.xlarge"

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "optional"
    http_put_response_hop_limit = 2
  }
}

resource "aws_s3_bucket" "telemetry_logs" {
  bucket = "example-cluster-telemetry-logs"
  acl    = "public-read"
}

resource "aws_iam_access_key" "legacy_ci_bot" {
  user = "legacy-ci-deployer"
}
