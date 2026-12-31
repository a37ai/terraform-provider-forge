# forge_natural_policy

Publish a natural language policy for an organization or a directory user. Use a service account with policy management access and stable manager and instance identifiers. This resource shares the eight active rule limit with the console.

```hcl
resource "forge_natural_policy" "production" {
  id         = "production-approval"
  name       = "Production infrastructure"
  condition  = "Require approval before applying production infrastructure changes. Allow plans and read-only inspection."
  action     = "require_approval"
  scope_kind = "organization"
}
```

Use a lowercase ID starting with a letter, followed by letters, digits, underscores or hyphens, up to 64 characters. For individual scope, set `scope_kind = "person"` and set `scope_id` to an active directory user ID. Omit it for organization scope.

For a selection, use `scope_kind = "content"`, omit `scope_id`, and specify up to 100 IDs across `users`, `groups`, `service_accounts`, `agents` and `products`. A user, group or service account match satisfies the subject filter. Agent and product filters each narrow that selection. For example, to cover a team on a specific product, use these fields in place of the organization scope above.

```hcl
scope_kind = "content"
groups     = [var.platform_group_id]
products   = [var.product_id]
```

The expected action is a check on the interpreted condition. Choose `block`, `require_approval`, `flag_for_review` or `allow`. Apply fails on a mismatch. Permissions require the corresponding feature and verification. Deterministic protections still apply. Never put credentials or personal data in a policy.

Import by ID using the original service account and manager. Destroy withdraws the published revision. If propagation fails after a save, read the current revision before retrying.

## Headless API

Under `/api/headless/v1/organizations/{organizationId}`, use the standard Terraform manager and instance headers, authorization and mutation controls. POST to `policy-plans/validate` with family `natural`, expectedRevision (zero on creation), sourceRef `{}` and definition fields id, name, condition, action, scopeKind and scopeId (empty string for organization). For selected targets use `"scopeKind":"content"`, `"scopeId":"content"` and an `appliesTo` object containing arrays of IDs keyed by `users`, `groups`, `serviceAccounts`, `agents` or `products`. PUT the same body with the returned validationToken to `natural-policies/{id}`. GET that path to read the active definition and revision. DELETE with the query parameter expectedRevision to withdraw. A changed revision or manager prevents mutation.
