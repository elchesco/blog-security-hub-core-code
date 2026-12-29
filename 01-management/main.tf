# Section "Baseline mínimo para una AWS Organization", step 1.
# Run in the ORGANIZATION MANAGEMENT ACCOUNT. Validated with terraform plan;
# NOT applied in the lab (the lab org has no member account to delegate to).
#
# Two resources on purpose:
#   aws_securityhub_organization_admin_account (provider 6.75) calls
#   EnableOrganizationAdminAccount WITHOUT the Feature field, and the API
#   defaults to Security Hub CSPM. The new Security Hub needs
#   --feature SecurityHubV2, which only the CLI/API sets today.
terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.75" }
  }
}

variable "home_region" {
  type    = string
  default = "us-east-1"
}

variable "security_account_id" {
  type        = string
  description = "Account that becomes delegated administrator (never the management account)."
}

provider "aws" {
  region = var.home_region
}

resource "aws_securityhub_organization_admin_account" "cspm" {
  admin_account_id = var.security_account_id
}

resource "terraform_data" "security_hub_v2_admin" {
  input = {
    account = var.security_account_id
    region  = var.home_region
  }

  provisioner "local-exec" {
    command = "aws securityhub enable-organization-admin-account --admin-account-id ${self.input.account} --feature SecurityHubV2 --region ${self.input.region}"
  }

  provisioner "local-exec" {
    when    = destroy
    command = "aws securityhub disable-organization-admin-account --admin-account-id ${self.input.account} --feature SecurityHubV2 --region ${self.input.region}"
  }
}
