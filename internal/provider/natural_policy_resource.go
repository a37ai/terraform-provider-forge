package provider

import (
	"context"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"net/http"
	"net/url"
	"slices"
	"strconv"
)

type naturalPolicyResource struct{ client *Client }
type naturalModel struct {
	Users           types.Set `tfsdk:"users"`
	Groups          types.Set `tfsdk:"groups"`
	ServiceAccounts types.Set `tfsdk:"service_accounts"`
	Agents          types.Set `tfsdk:"agents"`
	Products        types.Set `tfsdk:"products"`

	ID        types.String `tfsdk:"id"`
	Name      types.String `tfsdk:"name"`
	Condition types.String `tfsdk:"condition"`
	Scope     types.String `tfsdk:"scope_kind"`
	Subject   types.String `tfsdk:"scope_id"`
	Action    types.String `tfsdk:"action"`
	Revision  types.Int64  `tfsdk:"current_revision"`
	Binding   types.String `tfsdk:"validation_token"`
}

func newNaturalPolicyResource() resource.Resource { return &naturalPolicyResource{} }
func (*naturalPolicyResource) Metadata(_ context.Context, q resource.MetadataRequest, p *resource.MetadataResponse) {
	p.TypeName = q.ProviderTypeName + "_natural_policy"
}
func (*naturalPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, p *resource.SchemaResponse) {
	scopeSet := schema.SetAttribute{Optional: true, Computed: true, Default: setdefault.StaticValue(types.SetValueMust(types.StringType, nil)), ElementType: types.StringType}
	p.Schema = schema.Schema{Description: "A published natural language policy managed by this Terraform instance.", Attributes: map[string]schema.Attribute{
		"users":            scopeSet,
		"groups":           scopeSet,
		"service_accounts": scopeSet,
		"agents":           scopeSet,
		"products":         scopeSet,
		"id":               schema.StringAttribute{Required: true, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
		"name":             schema.StringAttribute{Required: true},
		"condition":        schema.StringAttribute{Required: true},
		"action":           schema.StringAttribute{Required: true, Description: "Expected interpretation of the condition. Use block, flag_for_review, require_approval or allow."},
		"scope_kind":       schema.StringAttribute{Required: true, Description: "organization, person or content. Use content with user, group, service account, agent or product IDs."},
		"scope_id":         schema.StringAttribute{Optional: true, Description: "Directory user ID for person scope."},
		"current_revision": schema.Int64Attribute{Computed: true},
		"validation_token": schema.StringAttribute{Computed: true, Sensitive: true},
	}}
}
func (r *naturalPolicyResource) Configure(_ context.Context, q resource.ConfigureRequest, p *resource.ConfigureResponse) {
	if q.ProviderData != nil {
		var ok bool
		r.client, ok = q.ProviderData.(*Client)
		if !ok {
			p.Diagnostics.AddError("Unexpected provider data", "Forge client not configured")
		}
	}
}
func (m naturalModel) selectors() map[string]types.Set {
	return map[string]types.Set{"users": m.Users, "groups": m.Groups, "serviceAccounts": m.ServiceAccounts, "agents": m.Agents, "products": m.Products}
}
func (m naturalModel) definition(ctx context.Context, d *diag.Diagnostics) map[string]any {
	def := map[string]any{"id": m.ID.ValueString(), "name": m.Name.ValueString(), "condition": m.Condition.ValueString(), "action": m.Action.ValueString(), "scopeKind": m.Scope.ValueString(), "scopeId": m.Subject.ValueString()}
	scope := map[string][]string{}
	for key, set := range m.selectors() {
		if set.IsUnknown() {
			d.AddError("Unknown policy scope", "Resolve the scope before applying.")
			return nil
		}
		if ids := policyStringSet(ctx, d, set); len(ids) > 0 {
			slices.Sort(ids)
			scope[key] = ids
		}
	}
	if len(scope) > 0 {
		if m.Scope.ValueString() != "content" || !m.Subject.IsNull() {
			d.AddError("Invalid scope", "Use scope_kind = content without scope_id when selecting targets.")
			return nil
		}
		def["scopeId"] = "content"
		def["appliesTo"] = scope
	} else if m.Scope.ValueString() == "content" {
		d.AddError("Empty scope", "Select one or more targets for content scope.")
		return nil
	}
	return def
}
func (m naturalModel) target() string {
	return "natural-policies/" + url.PathEscape(m.ID.ValueString())
}
func (r *naturalPolicyResource) ModifyPlan(ctx context.Context, q resource.ModifyPlanRequest, p *resource.ModifyPlanResponse) {
	if q.Plan.Raw.IsNull() {
		return
	}
	var m, old naturalModel
	p.Diagnostics.Append(q.Plan.Get(ctx, &m)...)
	if !q.State.Raw.IsNull() {
		p.Diagnostics.Append(q.State.Get(ctx, &old)...)
	}
	if p.Diagnostics.HasError() || m.ID.IsUnknown() || m.Name.IsUnknown() || m.Condition.IsUnknown() || m.Scope.IsUnknown() || m.Subject.IsUnknown() || m.Action.IsUnknown() {
		return
	}
	if m.Subject.ValueString() == "" && !m.Subject.IsNull() {
		p.Diagnostics.AddError("Invalid scope", "Omit scope_id for organization policies.")
		return
	}
	sameScope := true
	previous := old.selectors()
	for key, set := range m.selectors() {
		if set.IsUnknown() {
			return
		}
		for _, v := range set.Elements() {
			if v.IsUnknown() {
				return
			}
		}
		sameScope = sameScope && set.Equal(previous[key])
	}
	if sameScope && m.ID.Equal(old.ID) && m.Name.Equal(old.Name) && m.Condition.Equal(old.Condition) && m.Action.Equal(old.Action) && m.Subject.Equal(old.Subject) && m.Scope.Equal(old.Scope) {
		p.Diagnostics.Append(p.Plan.Set(ctx, old)...)
		return
	}
	revision := int64(0)
	if m.ID.Equal(old.ID) {
		revision = old.Revision.ValueInt64()
	}
	def := m.definition(ctx, &p.Diagnostics)
	if p.Diagnostics.HasError() {
		return
	}
	v, err := r.client.ValidatePolicyPlan(ctx, "natural", def, map[string]any{}, revision)
	if err != nil {
		p.Diagnostics.AddError("Cannot validate natural policy", err.Error())
		return
	}
	binding, err := policyBinding(v.ValidationToken)
	if err != nil {
		p.Diagnostics.AddError("Invalid policy plan", err.Error())
		return
	}
	p.Diagnostics.Append(p.Plan.SetAttribute(ctx, path.Root("validation_token"), binding)...)
}
func (r *naturalPolicyResource) apply(ctx context.Context, m *naturalModel, revision int64, d *diag.Diagnostics) {
	def, src := m.definition(ctx, d), map[string]any{}
	if d.HasError() {
		return
	}
	token, err := r.client.reviewedPolicyToken(ctx, "natural", def, src, revision, m.Binding.ValueString())
	if err != nil {
		d.AddError("Policy plan unavailable", err.Error())
		return
	}
	body := map[string]any{"family": "natural", "definition": def, "sourceRef": src, "expectedRevision": revision, "validationToken": token}
	var out struct{ Revision int64 }
	if err = r.client.Do(ctx, http.MethodPut, m.target(), body, &out); err != nil {
		d.AddError("Cannot publish policy", err.Error())
		return
	}
	m.Revision = types.Int64Value(out.Revision)
}
func (r *naturalPolicyResource) Create(ctx context.Context, q resource.CreateRequest, p *resource.CreateResponse) {
	var m naturalModel
	p.Diagnostics.Append(q.Plan.Get(ctx, &m)...)
	if !p.Diagnostics.HasError() {
		r.apply(ctx, &m, 0, &p.Diagnostics)
	}
	if !p.Diagnostics.HasError() {
		p.Diagnostics.Append(p.State.Set(ctx, m)...)
	}
}
func (r *naturalPolicyResource) Update(ctx context.Context, q resource.UpdateRequest, p *resource.UpdateResponse) {
	var m, old naturalModel
	p.Diagnostics.Append(q.Plan.Get(ctx, &m)...)
	p.Diagnostics.Append(q.State.Get(ctx, &old)...)
	if !p.Diagnostics.HasError() {
		r.apply(ctx, &m, old.Revision.ValueInt64(), &p.Diagnostics)
	}
	if !p.Diagnostics.HasError() {
		p.Diagnostics.Append(p.State.Set(ctx, m)...)
	}
}
func (r *naturalPolicyResource) Read(ctx context.Context, q resource.ReadRequest, p *resource.ReadResponse) {
	var m naturalModel
	p.Diagnostics.Append(q.State.Get(ctx, &m)...)
	if p.Diagnostics.HasError() {
		return
	}
	var out struct {
		Name, Condition, Action, ScopeKind, ScopeID string
		AppliesTo                                   map[string]any
		Revision                                    int64
	}
	if err := r.client.Do(ctx, http.MethodGet, m.target(), nil, &out); err != nil {
		if IsNotFound(err) {
			p.State.RemoveResource(ctx)
		} else {
			p.Diagnostics.AddError("Cannot read policy", err.Error())
		}
		return
	}
	m.Name, m.Condition, m.Action, m.Scope = types.StringValue(out.Name), types.StringValue(out.Condition), types.StringValue(out.Action), types.StringValue(out.ScopeKind)
	m.Subject = types.StringNull()
	for key, dest := range map[string]*types.Set{"users": &m.Users, "groups": &m.Groups, "serviceAccounts": &m.ServiceAccounts, "agents": &m.Agents, "products": &m.Products} {
		*dest = setStringStateDefaultEmpty(ctx, out.AppliesTo[key], &p.Diagnostics)
	}
	if out.ScopeKind != "content" && out.ScopeID != "" {
		m.Subject = types.StringValue(out.ScopeID)
	}
	m.Revision = types.Int64Value(out.Revision)
	p.Diagnostics.Append(p.State.Set(ctx, m)...)
}
func (r *naturalPolicyResource) Delete(ctx context.Context, q resource.DeleteRequest, p *resource.DeleteResponse) {
	var m naturalModel
	p.Diagnostics.Append(q.State.Get(ctx, &m)...)
	if p.Diagnostics.HasError() {
		return
	}
	if err := r.client.Do(ctx, http.MethodDelete, m.target()+"?expectedRevision="+strconv.FormatInt(m.Revision.ValueInt64(), 10), nil, nil); err != nil && !IsNotFound(err) {
		p.Diagnostics.AddError("Cannot withdraw policy", err.Error())
	}
}
func (*naturalPolicyResource) ImportState(ctx context.Context, q resource.ImportStateRequest, p *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), q, p)
}
