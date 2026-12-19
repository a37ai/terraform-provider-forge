# Run terraform test after init. No Forge credentials or live infrastructure.
mock_provider "forge" {}

run "disabled_pilot" {
  command = plan

  variables {
    endpoint     = "https://api.example.invalid"
    organization = "pilot"
    pilot_email  = "test@example.invalid"
    pilot_id     = "0123456789ab"
  }

  assert {
    condition = (
      !forge_content_policy.pilot.enabled &&
      strcontains(forge_content_policy.pilot.name, forge_content_policy.pilot.id) &&
      one(forge_content_policy.pilot.users) == var.pilot_email &&
      one(forge_content_policy.pilot.products) == "openai/codex" &&
      one(forge_content_policy.pilot.evaluate_on) == "prompt" &&
      forge_content_policy.pilot.action == "redact" &&
      forge_content_policy.pilot.conditions.value == "PILOT_TF_0123456789ab_ALPHA" &&
      forge_content_policy.pilot.redaction_pattern == forge_content_policy.pilot.conditions.value &&
      forge_content_policy.pilot.redaction_replacement == "[MASKED]"
    )
    error_message = "Expected one disabled prompt redaction for the exact pilot user, product and marker."
  }
}
