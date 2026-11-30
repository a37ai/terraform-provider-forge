package provider

import (
	"context"
	"net/http"
	"net/url"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Changed MCP tool definitions are either held for review ("hold": hidden from
// tools/list and blocked for tools/call until an administrator approves the new
// definition) or only reported ("notify").
var mcpToolChangeModes = []string{"hold", "notify"}

const mcpToolChangeModeDescription = `What happens when an approved MCP server changes a tool's description, input or output schema, or annotations. "hold" hides and blocks the tool until an administrator approves the new definition; "notify" keeps the tool available and flags the change in the Registry for review; administrators are alerted only when the risk scan rates it high risk.`

type mcpToolChangeModeAPI struct {
	ToolChangeMode          string `json:"toolChangeMode"`
	EffectiveToolChangeMode string `json:"effectiveToolChangeMode,omitempty"`
}

func mcpToolChangeModeClient(request resource.ConfigureRequest, response *resource.ConfigureResponse) *Client {
	if request.ProviderData == nil {
		return nil
	}
	client, ok := request.ProviderData.(*Client)
	if !ok {
		response.Diagnostics.AddError("Unexpected provider data", "Forge client not configured")
		return nil
	}
	return client
}

// forge_mcp_registry_settings

type mcpRegistrySettingsResource struct{ client *Client }

type mcpRegistrySettingsModel struct {
	ID             types.String `tfsdk:"id"`
	ToolChangeMode types.String `tfsdk:"tool_change_mode"`
}

func newMCPRegistrySettingsResource() resource.Resource { return &mcpRegistrySettingsResource{} }

func (r *mcpRegistrySettingsResource) Metadata(_ context.Context, request resource.MetadataRequest, response *resource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_mcp_registry_settings"
}

func (r *mcpRegistrySettingsResource) Schema(_ context.Context, _ resource.SchemaRequest, response *resource.SchemaResponse) {
	response.Schema = schema.Schema{
		Description: "Manage organization-wide MCP Registry settings. Declare at most one per organization; destroying it restores the defaults.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				Description:   "The provider organization ID.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"tool_change_mode": schema.StringAttribute{
				Required:    true,
				Description: mcpToolChangeModeDescription + ` Servers without their own setting use this default. The default is "hold".`,
				Validators:  []validator.String{stringvalidator.OneOf(mcpToolChangeModes...)},
			},
		},
	}
}

func (r *mcpRegistrySettingsResource) Configure(_ context.Context, request resource.ConfigureRequest, response *resource.ConfigureResponse) {
	r.client = mcpToolChangeModeClient(request, response)
}

func (r *mcpRegistrySettingsResource) Create(ctx context.Context, request resource.CreateRequest, response *resource.CreateResponse) {
	var model mcpRegistrySettingsModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &model)...)
	r.apply(ctx, &model, &response.Diagnostics)
	if !response.Diagnostics.HasError() {
		response.Diagnostics.Append(response.State.Set(ctx, &model)...)
	}
}

func (r *mcpRegistrySettingsResource) Update(ctx context.Context, request resource.UpdateRequest, response *resource.UpdateResponse) {
	var model mcpRegistrySettingsModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &model)...)
	r.apply(ctx, &model, &response.Diagnostics)
	if !response.Diagnostics.HasError() {
		response.Diagnostics.Append(response.State.Set(ctx, &model)...)
	}
}

func (r *mcpRegistrySettingsResource) apply(ctx context.Context, model *mcpRegistrySettingsModel, diagnostics *diag.Diagnostics) {
	if diagnostics.HasError() {
		return
	}
	var result mcpToolChangeModeAPI
	body := map[string]string{"toolChangeMode": model.ToolChangeMode.ValueString()}
	if err := r.client.Do(ctx, http.MethodPut, "mcp-registry/settings", body, &result); err != nil {
		diagnostics.AddError("Save Forge MCP Registry settings", err.Error())
		return
	}
	model.ID = types.StringValue(r.client.organizationID)
	model.ToolChangeMode = types.StringValue(result.ToolChangeMode)
}

func (r *mcpRegistrySettingsResource) Read(ctx context.Context, request resource.ReadRequest, response *resource.ReadResponse) {
	var model mcpRegistrySettingsModel
	response.Diagnostics.Append(request.State.Get(ctx, &model)...)
	if response.Diagnostics.HasError() {
		return
	}
	var result mcpToolChangeModeAPI
	if err := r.client.Do(ctx, http.MethodGet, "mcp-registry/settings", nil, &result); err != nil {
		response.Diagnostics.AddError("Read Forge MCP Registry settings", err.Error())
		return
	}
	model.ID = types.StringValue(r.client.organizationID)
	model.ToolChangeMode = types.StringValue(result.ToolChangeMode)
	response.Diagnostics.Append(response.State.Set(ctx, &model)...)
}

func (r *mcpRegistrySettingsResource) Delete(ctx context.Context, _ resource.DeleteRequest, response *resource.DeleteResponse) {
	if err := r.client.Do(ctx, http.MethodDelete, "mcp-registry/settings", nil, nil); err != nil && !IsNotFound(err) {
		response.Diagnostics.AddError("Reset Forge MCP Registry settings", err.Error())
	}
}

func (r *mcpRegistrySettingsResource) ImportState(ctx context.Context, request resource.ImportStateRequest, response *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), request, response)
}

// forge_mcp_server_tool_change_mode

type mcpServerToolChangeModeResource struct{ client *Client }

type mcpServerToolChangeModeModel struct {
	ServerID                types.String `tfsdk:"server_id"`
	ToolChangeMode          types.String `tfsdk:"tool_change_mode"`
	EffectiveToolChangeMode types.String `tfsdk:"effective_tool_change_mode"`
}

func newMCPServerToolChangeModeResource() resource.Resource {
	return &mcpServerToolChangeModeResource{}
}

func (r *mcpServerToolChangeModeResource) Metadata(_ context.Context, request resource.MetadataRequest, response *resource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_mcp_server_tool_change_mode"
}

func (r *mcpServerToolChangeModeResource) Schema(_ context.Context, _ resource.SchemaRequest, response *resource.SchemaResponse) {
	response.Schema = schema.Schema{
		Description: "Override, for one existing MCP Registry server, what happens when the server changes a tool's definition. Destroying it makes the server inherit the organization default.",
		Attributes: map[string]schema.Attribute{
			"server_id": schema.StringAttribute{
				Required:      true,
				Description:   "The ID or slug of an existing MCP Registry gateway server in the provider organization.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"tool_change_mode": schema.StringAttribute{
				Required:    true,
				Description: mcpToolChangeModeDescription,
				Validators:  []validator.String{stringvalidator.OneOf(mcpToolChangeModes...)},
			},
			"effective_tool_change_mode": schema.StringAttribute{
				Computed:    true,
				Description: "The mode Forge applies to this server.",
			},
		},
	}
}

func (r *mcpServerToolChangeModeResource) Configure(_ context.Context, request resource.ConfigureRequest, response *resource.ConfigureResponse) {
	r.client = mcpToolChangeModeClient(request, response)
}

func (r *mcpServerToolChangeModeResource) Create(ctx context.Context, request resource.CreateRequest, response *resource.CreateResponse) {
	var model mcpServerToolChangeModeModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &model)...)
	r.apply(ctx, &model, &response.Diagnostics)
	if !response.Diagnostics.HasError() {
		response.Diagnostics.Append(response.State.Set(ctx, &model)...)
	}
}

func (r *mcpServerToolChangeModeResource) Update(ctx context.Context, request resource.UpdateRequest, response *resource.UpdateResponse) {
	var model mcpServerToolChangeModeModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &model)...)
	r.apply(ctx, &model, &response.Diagnostics)
	if !response.Diagnostics.HasError() {
		response.Diagnostics.Append(response.State.Set(ctx, &model)...)
	}
}

func (r *mcpServerToolChangeModeResource) apply(ctx context.Context, model *mcpServerToolChangeModeModel, diagnostics *diag.Diagnostics) {
	if diagnostics.HasError() {
		return
	}
	var result mcpToolChangeModeAPI
	body := map[string]string{"toolChangeMode": model.ToolChangeMode.ValueString()}
	if err := r.client.Do(ctx, http.MethodPut, model.apiPath(), body, &result); err != nil {
		diagnostics.AddError("Save Forge MCP server tool change mode", err.Error())
		return
	}
	model.ToolChangeMode = types.StringValue(result.ToolChangeMode)
	model.EffectiveToolChangeMode = types.StringValue(result.EffectiveToolChangeMode)
}

func (r *mcpServerToolChangeModeResource) Read(ctx context.Context, request resource.ReadRequest, response *resource.ReadResponse) {
	var model mcpServerToolChangeModeModel
	response.Diagnostics.Append(request.State.Get(ctx, &model)...)
	if response.Diagnostics.HasError() {
		return
	}
	var result mcpToolChangeModeAPI
	err := r.client.Do(ctx, http.MethodGet, model.apiPath(), nil, &result)
	if IsNotFound(err) {
		response.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		response.Diagnostics.AddError("Read Forge MCP server tool change mode", err.Error())
		return
	}
	// No override means the server inherits the organization default, so the
	// override Terraform declared no longer exists.
	if result.ToolChangeMode == "" {
		response.State.RemoveResource(ctx)
		return
	}
	model.ToolChangeMode = types.StringValue(result.ToolChangeMode)
	model.EffectiveToolChangeMode = types.StringValue(result.EffectiveToolChangeMode)
	response.Diagnostics.Append(response.State.Set(ctx, &model)...)
}

func (r *mcpServerToolChangeModeResource) Delete(ctx context.Context, request resource.DeleteRequest, response *resource.DeleteResponse) {
	var model mcpServerToolChangeModeModel
	response.Diagnostics.Append(request.State.Get(ctx, &model)...)
	if response.Diagnostics.HasError() {
		return
	}
	if err := r.client.Do(ctx, http.MethodDelete, model.apiPath(), nil, nil); err != nil && !IsNotFound(err) {
		response.Diagnostics.AddError("Remove Forge MCP server tool change mode", err.Error())
	}
}

func (r *mcpServerToolChangeModeResource) ImportState(ctx context.Context, request resource.ImportStateRequest, response *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("server_id"), request, response)
}

func (model mcpServerToolChangeModeModel) apiPath() string {
	return "mcp-registry/" + url.PathEscape(model.ServerID.ValueString()) + "/tool-change-mode"
}

var _ resource.ResourceWithConfigure = (*mcpRegistrySettingsResource)(nil)
var _ resource.ResourceWithImportState = (*mcpRegistrySettingsResource)(nil)
var _ resource.ResourceWithConfigure = (*mcpServerToolChangeModeResource)(nil)
var _ resource.ResourceWithImportState = (*mcpServerToolChangeModeResource)(nil)
