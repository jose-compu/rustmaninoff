resource "aws_iam_access_key" "ci" {
  user = "ci"
}

# Commented out key, ignored by the secret scan: AKIAQQQQWWWWEEEERRRR
provider "aws" {
  access_key = "AKIAQQQQWWWWEEEERRRR"
  secret_key = "wJalrXUtnFEMIK7MDENGbPxRfiCYNOTREALKEY1234"
}

locals {
  github_token = "ghp_NOTREALNOTREALNOTREALNOTREALNOTREA12"
  gitlab_token = "glpat-NOTREALNOTREALNOTREAL"
  db_url       = "postgres://appuser:N0tRealDbPassw0rd@db.internal:5432/app"
  jwt          = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.NOTREALSIGNATURENOTREAL"
  password     = var.db_password
  api_key      = "changeme"
}

resource "aws_instance" "skipped" {
  # checkov:skip=RMN_SECRET_1:rotated outside Terraform
  user_data = "AKIAZZZZXXXXCCCCVVVV"
}

resource "tls_private_key" "demo" {
  private_key_pem = <<-EOT
    -----BEGIN RSA PRIVATE KEY-----
    NOTREALKEYMATERIALNOTREALKEYMATERIAL
    -----END RSA PRIVATE KEY-----
  EOT
}
