package provider

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestTerraformCLIMCPToolChangeModes drives the real Terraform binary through
// the organization default and a per-server override for changed MCP tool
// definitions: create, no-op plan, import, update, drift repair, and destroy
// back to the defaults.
func TestTerraformCLIMCPToolChangeModes(t *testing.T) {
	terraform := strings.TrimSpace(os.Getenv("FORGE_TERRAFORM_CLI"))
	if terraform == "" {
		t.Skip("set FORGE_TERRAFORM_CLI to a Terraform or OpenTofu executable")
	}
	var mu sync.Mutex
	orgMode := "hold"
	serverOverride := map[string]string{}
	writes := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		path := strings.TrimPrefix(r.URL.Path, "/api/headless/v1/organizations/org.acceptance/")
		mu.Lock()
		defer mu.Unlock()
		var body struct {
			ToolChangeMode string `json:"toolChangeMode"`
		}
		if r.Method == http.MethodPut {
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || (body.ToolChangeMode != "hold" && body.ToolChangeMode != "notify") {
				http.Error(w, `{"message":"invalid toolChangeMode"}`, http.StatusBadRequest)
				return
			}
			writes[r.Method+" "+path]++
		}
		if r.Method == http.MethodDelete {
			writes[r.Method+" "+path]++
		}
		switch {
		case r.Method == http.MethodGet && path == "policy-contracts/capabilities":
			_, _ = w.Write([]byte(`{"policySchemaVersion":"forge.policy.families.v1","regoLanguageVersion":"forge.rego.v1","regoCompilerFingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","terraformPolicyProtocol":"forge.terraform.policy.v1","terraformGatewayProtocol":"forge.terraform.llm-gateway-plan.v1","terraformOwnershipBinding":"service_account_principal"}`))
		case path == "mcp-registry/settings":
			switch r.Method {
			case http.MethodPut:
				orgMode = body.ToolChangeMode
			case http.MethodDelete:
				orgMode = "hold"
			}
			_, _ = fmt.Fprintf(w, `{"toolChangeMode":%q}`, orgMode)
		case strings.HasPrefix(path, "mcp-registry/") && strings.HasSuffix(path, "/tool-change-mode"):
			ref := strings.TrimSuffix(strings.TrimPrefix(path, "mcp-registry/"), "/tool-change-mode")
			if ref != "mcri_tickets" {
				http.Error(w, `{"message":"MCP gateway server not found"}`, http.StatusNotFound)
				return
			}
			switch r.Method {
			case http.MethodPut:
				serverOverride[ref] = body.ToolChangeMode
			case http.MethodDelete:
				delete(serverOverride, ref)
			}
			effective := serverOverride[ref]
			if effective == "" {
				effective = orgMode
			}
			_, _ = fmt.Fprintf(w, `{"toolChangeMode":%q,"effectiveToolChangeMode":%q}`, serverOverride[ref], effective)
		default:
			http.Error(w, `{"message":"unexpected path"}`, http.StatusNotFound)
		}
	}))
	defer server.Close()

	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runAcceptanceCommand(t, "go", []string{"build", "-o", filepath.Join(binDir, "terraform-provider-forge"), "./tools/terraform-provider-forge"}, repositoryRoot(t), nil)
	rc := filepath.Join(root, "terraform.rc")
	if err := os.WriteFile(rc, []byte(fmt.Sprintf("provider_installation {\n  dev_overrides {\n    \"a37ai/forge\" = %q\n  }\n  direct {}\n}\n", binDir)), 0o600); err != nil {
		t.Fatal(err)
	}
	env := []string{"TF_CLI_CONFIG_FILE=" + rc, "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1"}
	work := t.TempDir()
	write := func(orgValue, serverValue string) {
		t.Helper()
		hcl := fmt.Sprintf(`terraform {
  required_providers { forge = { source = "a37ai/forge" } }
}
provider "forge" {
  endpoint         = %q
  organization_id  = "org.acceptance"
  api_token        = "acceptance-token"
  manager_id       = "security-repository"
  manager_instance = "production"
}
resource "forge_mcp_registry_settings" "org" {
  tool_change_mode = %q
}
resource "forge_mcp_server_tool_change_mode" "tickets" {
  server_id        = "mcri_tickets"
  tool_change_mode = %q
}
`, server.URL, orgValue, serverValue)
		if err := os.WriteFile(filepath.Join(work, "main.tf"), []byte(hcl), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	apply := func() {
		t.Helper()
		runAcceptanceCommand(t, terraform, []string{"apply", "-auto-approve", "-input=false", "-no-color"}, work, env)
	}
	noChanges := func(label string) {
		t.Helper()
		if output := runAcceptanceCommand(t, terraform, []string{"plan", "-detailed-exitcode", "-input=false", "-no-color"}, work, env); !strings.Contains(output, "No changes") {
			t.Fatalf("%s: plan was not a no-op:\n%s", label, output)
		}
	}
	state := func() (string, string) {
		mu.Lock()
		defer mu.Unlock()
		return orgMode, serverOverride["mcri_tickets"]
	}

	write("notify", "hold")
	apply()
	if org, srv := state(); org != "notify" || srv != "hold" {
		t.Fatalf("after create org=%q server=%q", org, srv)
	}
	noChanges("create")
	runRefreshOnlyNoChanges(t, terraform, work, env)

	for _, imported := range []struct{ address, id string }{
		{"forge_mcp_registry_settings.org", "org.acceptance"},
		{"forge_mcp_server_tool_change_mode.tickets", "mcri_tickets"},
	} {
		runAcceptanceCommand(t, terraform, []string{"state", "rm", imported.address}, work, env)
		runAcceptanceCommand(t, terraform, []string{"import", "-input=false", "-no-color", imported.address, imported.id}, work, env)
	}
	noChanges("import")

	write("hold", "notify")
	apply()
	if org, srv := state(); org != "hold" || srv != "notify" {
		t.Fatalf("after update org=%q server=%q", org, srv)
	}
	noChanges("update")

	// Out-of-band console edits are drift that the next apply repairs. A
	// removed server override drops the resource from state so apply recreates it.
	mu.Lock()
	orgMode = "notify"
	delete(serverOverride, "mcri_tickets")
	mu.Unlock()
	if output := runAcceptanceCommandExpectExitCode(t, terraform, []string{"plan", "-detailed-exitcode", "-input=false", "-no-color"}, work, env, 2); !strings.Contains(output, "forge_mcp_registry_settings.org") || !strings.Contains(output, "forge_mcp_server_tool_change_mode.tickets") {
		t.Fatalf("drift was not planned:\n%s", output)
	}
	apply()
	if org, srv := state(); org != "hold" || srv != "notify" {
		t.Fatalf("after drift repair org=%q server=%q", org, srv)
	}
	noChanges("drift repair")

	write("off", "hold")
	if output := runAcceptanceCommandExpectExitCode(t, terraform, []string{"validate", "-no-color"}, work, env, 1); !strings.Contains(output, "hold") {
		t.Fatalf("unsupported mode was not rejected:\n%s", output)
	}
	write("hold", "notify")

	runAcceptanceCommand(t, terraform, []string{"destroy", "-auto-approve", "-input=false", "-no-color"}, work, env)
	if org, srv := state(); org != "hold" || srv != "" {
		t.Fatalf("after destroy org=%q server=%q, want defaults", org, srv)
	}
	mu.Lock()
	defer mu.Unlock()
	if writes["DELETE mcp-registry/settings"] != 1 || writes["DELETE mcp-registry/mcri_tickets/tool-change-mode"] != 1 {
		t.Fatalf("destroy writes = %v", writes)
	}
}
