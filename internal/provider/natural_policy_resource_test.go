package provider

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func TestNaturalPolicyApplyChecksReviewedBinding(t *testing.T) {
	token := acceptanceToken(1)
	writes := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Family, ValidationToken string
			ExpectedRevision        int64
			Definition              map[string]string
		}
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil || q.Family != "natural" || q.ExpectedRevision != 2 || q.Definition["scopeKind"] != "person" || q.Definition["scopeId"] != "user" {
			t.Error("unexpected plan or definition")
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/headless/v1/organizations/org/policy-plans/validate":
			json.NewEncoder(w).Encode(map[string]any{"valid": true, "validationToken": token, "schemaVersion": "forge.policy.families.v1", "compilerFingerprint": "compiler"})
		case "PUT /api/headless/v1/organizations/org/natural-policies/export":
			if q.ValidationToken != token {
				t.Error("unsigned mutation")
			}
			writes++
			json.NewEncoder(w).Encode(map[string]int{"revision": 9})
		default:
			t.Error("invalid route")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	client, err := NewClient(server.URL, "org", "secret", "manager", "workspace", "test", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	r := naturalPolicyResource{client: client}
	m := naturalModel{ID: types.StringValue("export"), Name: types.StringValue("Export"), Condition: types.StringValue("Block exports"), Action: types.StringValue("block"), Scope: types.StringValue("person"), Subject: types.StringValue("user"), Binding: types.StringValue("changed")}
	var denied, ok diag.Diagnostics
	r.apply(t.Context(), &m, 2, &denied)
	if !denied.HasError() || writes != 0 {
		t.Fatal("unreviewed write")
	}
	binding, err := policyBinding(token)
	if err != nil {
		t.Fatal(err)
	}
	m.Binding = types.StringValue(binding)
	r.apply(t.Context(), &m, 2, &ok)
	if ok.HasError() || writes != 1 || m.Revision.ValueInt64() != 9 {
		t.Fatal(ok, writes)
	}
}

func TestNaturalPolicyTargetSelection(t *testing.T) {
	groups, diags := types.SetValueFrom(t.Context(), types.StringType, []string{"platform", "infra"})
	m := naturalModel{Scope: types.StringValue("content"), Groups: groups}
	def := m.definition(t.Context(), &diags)
	if diags.HasError() || def["scopeId"] != "content" || def["appliesTo"].(map[string][]string)["groups"][0] != "infra" {
		t.Fatal(def, diags)
	}
	m.Scope = types.StringValue("organization")
	if m.definition(t.Context(), &diags) != nil || !diags.HasError() {
		t.Fatal("silently widened selection")
	}
}
