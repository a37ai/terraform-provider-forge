terraform {
  required_version = ">= 1.11.0"

  required_providers {
    forge = {
      source  = "a37ai/forge"
      version = "~> 0.10.0"
    }
  }
}

variable "endpoint" { type = string }
variable "organization" { type = string }
variable "pilot_email" { type = string }
variable "pilot_id" {
  type = string
  validation {
    condition     = can(regex("^[a-f0-9]{12}$", var.pilot_id))
    error_message = "Use the same 12 lowercase hexadecimal characters throughout this pilot."
  }
}

provider "forge" {
  endpoint         = var.endpoint
  organization_id  = var.organization
  manager_id       = "security-policies"
  manager_instance = "pilot-${var.pilot_id}"
}

locals {
  marker = "PILOT_TF_${var.pilot_id}_ALPHA"
}

resource "forge_content_policy" "pilot" {
  id          = "pilot-tf-${var.pilot_id}"
  name        = "Mask a synthetic build ID (pilot-tf-${var.pilot_id})"
  enabled     = false
  users       = [var.pilot_email]
  products    = ["openai/codex"]
  evaluate_on = ["prompt"]
  conditions = {
    field = "request.prompt"
    op    = "matches"
    value = local.marker
  }
  action                = "redact"
  redaction_strategy    = "constant"
  redaction_apply_to    = "matches"
  redaction_replacement = "[MASKED]"
  redaction_pattern     = local.marker
}
