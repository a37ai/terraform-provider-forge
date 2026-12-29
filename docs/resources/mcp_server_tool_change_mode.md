---
page_title: 'forge_mcp_server_tool_change_mode Resource - terraform-provider-forge'
subcategory: ''
description: |-
  Override what happens when one MCP Registry server changes its tool definitions.
---

# forge_mcp_server_tool_change_mode (Resource)

For Registry installs, use Forge provider 0.10.0 or later. Version 0.8.0 lacks this resource.

Override, for one existing MCP Registry gateway server, what happens when the
server changes a tool's description, input or output schema, or annotations.
Without this resource the server uses the organization default from
`forge_mcp_registry_settings`.

- `hold`: the tool is hidden from clients and its calls are blocked until an
  administrator approves the new definition in the Registry.
- `notify`: the tool stays available and the change is flagged in the
  Registry for review. Administrators are alerted only when the risk scan rates
  the change high risk.

## Example

```hcl
data "forge_mcp_server" "internal_tools" {
  selector = "Internal Tools"
}

resource "forge_mcp_server_tool_change_mode" "internal_tools" {
  server_id        = data.forge_mcp_server.internal_tools.id
  tool_change_mode = "notify"
}
```

## Schema

- `server_id` (String, Required) The ID or slug of an existing MCP Registry
  gateway server. Changing it replaces the resource.
- `tool_change_mode` (String, Required) `hold` or `notify`.
- `effective_tool_change_mode` (String, Read-only) The mode Forge applies to
  the server.

## Import and destroy

Import an existing override using the same value as `server_id`, usually the
MCP Registry server ID. Importing a slug while the configuration uses the ID
plans a replacement.

```shell
terraform import forge_mcp_server_tool_change_mode.internal_tools mcri_example
```

Destroying the resource removes the override; the server then uses the
organization default.
