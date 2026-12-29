# Section "Baseline mínimo para una AWS Organization", step 2, and
# "Menos ruido: automation rules y tickets a Jira".
# Run in the DELEGATED ADMIN (security) ACCOUNT, home Region.
# The API calls behind every resource here ran in the lab (us-east-1);
# this Terraform was validated with plan, not applied.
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

variable "linked_regions" {
  type        = list(string)
  description = "Regions whose findings aggregate into home_region."
  default     = ["us-east-2", "us-west-2"]
}

variable "jira_connector_arn" {
  type        = string
  description = "ARN of an existing Security Hub Jira Cloud connector. Empty = no ticket rule."
  default     = ""
}

provider "aws" {
  region = var.home_region
}

# NOT aws_securityhub_account_v2: in provider 6.75 it calls EnableSecurityHubV2
# without SecurityHubPlan, and the API then turns on SECURITYHUB_ESSENTIALS
# (paid after a 30-day trial). Measured in the lab:
#   enable without plan -> "SecurityHubPlan": "SECURITYHUB_ESSENTIALS"
# This enables core explicitly and refuses to touch an account already on
# Essentials. To manage the hub with the native resource later, import it
# (import block with identity.arn) AFTER enabling it here.
resource "terraform_data" "security_hub_core" {
  input = var.home_region

  provisioner "local-exec" {
    command = <<-EOT
      set -eu
      plan=$(aws securityhub describe-security-hub-v2 --region ${self.input} --query SecurityHubPlan --output text 2>/dev/null || true)
      case "$plan" in
        SECURITYHUB) echo "Security Hub core already enabled" ;;
        SECURITYHUB_ESSENTIALS) echo "Essentials is ON here; change it on purpose with update-security-hub-v2" >&2; exit 1 ;;
        *) aws securityhub enable-security-hub-v2 --security-hub-plan SECURITYHUB --region ${self.input} ;;
      esac
    EOT
  }

  provisioner "local-exec" {
    when    = destroy
    command = "aws securityhub disable-security-hub-v2 --region ${self.input}"
  }
}

# ALL_REGIONS was rejected in the lab:
#   "RegionLinkingMode must be set to 'SPECIFIED_REGIONS'"
resource "aws_securityhub_aggregator_v2" "this" {
  region_linking_mode = "SPECIFIED_REGIONS"
  linked_regions      = var.linked_regions

  depends_on = [terraform_data.security_hub_core]
}

# Criteria cannot use the fields a rule can write (severity, severity_id,
# status, status_id, comment, metadata.uid). Filter on the detector's own
# severity instead: vendor_attributes.severity_id. Descriptions accept plain
# ASCII only (no accents, no = : ( ) /). One action per rule.
resource "aws_securityhub_automation_rule_v2" "suppress_sandbox_low" {
  rule_name   = "suppress-sandbox-low"
  description = "Low and informational findings on sandbox resources are suppressed"
  rule_order  = 10

  criteria {
    ocsf_finding_criteria_json = jsonencode({
      CompositeFilters = [
        { MapFilters = [{ FieldName = "resources.tags", Filter = { Key = "env", Value = "sandbox", Comparison = "EQUALS" } }] },
        { NumberFilters = [{ FieldName = "vendor_attributes.severity_id", Filter = { Lte = 2 } }] },
      ]
      CompositeOperator = "AND"
    })
  }

  action {
    type = "FINDING_FIELDS_UPDATE"
    finding_fields_update {
      status_id = 3 # OCSF Suppressed
      comment   = "Auto suppressed, low severity in sandbox"
    }
  }

  depends_on = [aws_securityhub_aggregator_v2.this]
}

resource "aws_securityhub_automation_rule_v2" "escalate_exploitable_cves" {
  rule_name   = "escalate-exploitable-cves"
  description = "CVEs with a known exploit and an available fix are raised to critical"
  rule_order  = 20

  criteria {
    ocsf_finding_criteria_json = jsonencode({
      CompositeFilters = [{
        BooleanFilters = [
          { FieldName = "vulnerabilities.is_exploit_available", Filter = { Value = true } },
          { FieldName = "vulnerabilities.is_fix_available", Filter = { Value = true } },
        ]
        Operator = "AND"
      }]
      CompositeOperator = "AND"
    })
  }

  action {
    type = "FINDING_FIELDS_UPDATE"
    finding_fields_update {
      severity_id = 5 # OCSF Critical
      comment     = "Escalated, exploit available and fix available"
    }
  }

  depends_on = [aws_securityhub_aggregator_v2.this]
}

# NOT TESTED: needs a Jira Cloud connector (OAuth handshake done once in the
# console or with register-connector-v2). Opens a ticket for high/critical
# detector severity on production resources.
resource "aws_securityhub_automation_rule_v2" "jira_prod_high" {
  count = var.jira_connector_arn == "" ? 0 : 1

  rule_name   = "jira-prod-high"
  description = "High and critical findings on production resources open a Jira ticket"
  rule_order  = 30

  criteria {
    ocsf_finding_criteria_json = jsonencode({
      CompositeFilters = [
        { MapFilters = [{ FieldName = "resources.tags", Filter = { Key = "env", Value = "prod", Comparison = "EQUALS" } }] },
        { NumberFilters = [{ FieldName = "vendor_attributes.severity_id", Filter = { Gte = 4 } }] },
      ]
      CompositeOperator = "AND"
    })
  }

  action {
    type = "EXTERNAL_INTEGRATION"
    external_integration_configuration {
      connector_arn = var.jira_connector_arn
    }
  }

  depends_on = [aws_securityhub_aggregator_v2.this]
}

output "aggregator_arn" {
  value = aws_securityhub_aggregator_v2.this.arn
}
