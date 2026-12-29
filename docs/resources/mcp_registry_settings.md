---
page_title: 'forge_mcp_registry_settings Resource - terraform-provider-forge'
subcategory: ''
description: |-
  Manage organization-wide MCP Registry settings.
---

# forge_mcp_registry_settings (Resource)

For Registry installs, use Forge provider 0.10.0 or later. Version 0.8.0 lacks this resource.

Manage organization-wide MCP Registry settings. Declare at most one per
organization.

`tool_change_mode` decides what happens when an approved MCP server changes a
tool's description, input or output schema, or annotations:

- `hold` (default): the tool is hidden from clients and its calls are blocked
  until an administrator approves the new definition in the Registry.
- `notify`: the tool stays available and the change is flagged in the
  Registry for review. Administrators are alerted only when the risk scan rates
  the change high risk.

Servers without their own `forge_mcp_server_tool_change_mode` use this default.

## Example

```hcl
resource "forge_mcp_registry_settings" "this" {
  tool_change_mode = "hold"
}
```

## Schema

- `tool_change_mode` (String, Required) `hold` or `notify`.
- `id` (String, Read-only) The provider organization ID.

## Import and destroy

Import the organization's current settings with any ID; the provider
organization ID is used.

```shell
terraform import forge_mcp_registry_settings.this org_example
```

Destroying the resource restores the default, `hold`.
