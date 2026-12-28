resource "aws_instance" "app" {
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
}
resource "aws_s3_bucket" "data" {}
resource "aws_s3_bucket_public_access_block" "data" {
  block_public_acls = true
}
resource "aws_kms_key" "cmk" {
  enable_key_rotation = true
}
resource "aws_vpc_endpoint" "s3" {}
resource "aws_cloudtrail" "audit" {}
resource "aws_iam_policy" "boundary" {}
resource "aws_organizations_policy" "scp" {
  type = "SERVICE_CONTROL_POLICY"
}
resource "aws_networkfirewall_rule_group" "egress_proxy" {}
