package provider

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type acceptanceStoredPolicy struct {
	Definition map[string]any
	SourceRef  map[string]any
	Revision   int64
}

type acceptanceAuthorityState struct {
	PolicyID        string
	Revision        int64
	ManagementMode  string
	ManagerID       string
	ManagerInstance string
}

// TestTerraformCLIFullLifecycle drives the real Terraform binary and provider
// protocol. It is opt-in so ordinary Go tests remain portable; GA/release CI
// sets FORGE_TERRAFORM_CLI to every supported Terraform/OpenTofu binary.
func TestTerraformCLIFullLifecycle(t *testing.T) {
	terraform := strings.TrimSpace(os.Getenv("FORGE_TERRAFORM_CLI"))
	if terraform == "" {
		t.Skip("set FORGE_TERRAFORM_CLI to a Terraform or OpenTofu executable")
	}
	if _, err := os.Stat(terraform); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var policy *acceptanceStoredPolicy
	var tombstoneRevision int64
	var planCalls, writes, deletes int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer acceptance-token" || r.Header.Get("X-Forge-Terraform-Manager") != "ga-repository" || r.Header.Get("X-Forge-Terraform-Instance") != "acceptance" {
			http.Error(w, `{"error":"missing scoped Terraform identity"}`, http.StatusForbidden)
			return
		}
		base := "/api/headless/v1/organizations/org.acceptance/"
		path := strings.TrimPrefix(r.URL.Path, base)
		switch {
		case r.Method == http.MethodGet && path == "policy-contracts/capabilities":
			_, _ = w.Write([]byte(`{"policySchemaVersion":"forge.policy.families.v1","regoLanguageVersion":"forge.rego.v1","regoCompilerFingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","terraformPolicyProtocol":"forge.terraform.policy.v1","terraformGatewayProtocol":"forge.terraform.llm-gateway-plan.v1","terraformOwnershipBinding":"service_account_principal"}`))
		case r.Method == http.MethodPost && path == "policy-plans/validate":
			var body struct {
				Definition       map[string]any `json:"definition"`
				SourceRef        map[string]any `json:"sourceRef"`
				ExpectedRevision int64          `json:"expectedRevision"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				http.Error(w, `{"error":"invalid plan"}`, http.StatusBadRequest)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if (policy == nil && body.ExpectedRevision != 0) || (policy != nil && body.ExpectedRevision != policy.Revision) {
				http.Error(w, `{"error":"stale revision"}`, http.StatusConflict)
				return
			}
			planCalls++
			_, _ = fmt.Fprintf(w, `{"valid":true,"validationToken":%q,"schemaVersion":"forge.policy.families.v1","compilerFingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`, acceptanceToken(planCalls))
		case (r.Method == http.MethodPost && path == "content-policies") || (r.Method == http.MethodPut && path == "content-policies/acceptance-policy"):
			var body struct {
				Definition       map[string]any `json:"definition"`
				SourceRef        map[string]any `json:"sourceRef"`
				ExpectedRevision int64          `json:"expectedRevision"`
				ValidationToken  string         `json:"validationToken"`
			}
			mu.Lock()
			defer mu.Unlock()
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ValidationToken != acceptanceToken(planCalls) {
				http.Error(w, `{"error":"missing authoritative plan binding"}`, http.StatusConflict)
				return
			}
			if (policy == nil && body.ExpectedRevision != 0) || (policy != nil && body.ExpectedRevision != policy.Revision) {
				http.Error(w, `{"error":"stale apply"}`, http.StatusConflict)
				return
			}
			revision := int64(1)
			if policy != nil {
				revision = policy.Revision + 1
			} else if tombstoneRevision > 0 {
				revision = tombstoneRevision + 1
			}
			policy = &acceptanceStoredPolicy{Definition: body.Definition, SourceRef: body.SourceRef, Revision: revision}
			writes++
			writeAcceptancePolicy(w, policy)
		case r.Method == http.MethodGet && path == "content-policies/acceptance-policy":
			mu.Lock()
			defer mu.Unlock()
			if policy == nil {
				http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
				return
			}
			writeAcceptancePolicy(w, policy)
		case r.Method == http.MethodDelete && strings.HasPrefix(path, "content-policies/acceptance-policy"):
			mu.Lock()
			if policy != nil {
				tombstoneRevision = policy.Revision
			}
			policy = nil
			deletes++
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, fmt.Sprintf(`{"error":"unexpected %s %s"}`, r.Method, path), http.StatusNotFound)
		}
	}))
	defer server.Close()

	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	providerBinary := filepath.Join(binDir, "terraform-provider-forge")
	runAcceptanceCommand(t, "go", []string{"build", "-o", providerBinary, "./tools/terraform-provider-forge"}, repositoryRoot(t), nil)
	rc := filepath.Join(root, "terraform.rc")
	if err := os.WriteFile(rc, []byte(fmt.Sprintf("provider_installation {\n  dev_overrides {\n    \"a37ai/forge\" = %q\n  }\n  direct {}\n}\n", binDir)), 0o600); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(root, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	writeConfig := func(description string) {
		hcl := fmt.Sprintf(`terraform {
  required_providers {
    forge = { source = "a37ai/forge" }
  }
}
provider "forge" {
  endpoint = %q
  organization_id = "org.acceptance"
  api_token = "acceptance-token"
  manager_id = "ga-repository"
  manager_instance = "acceptance"
}
resource "forge_content_policy" "test" {
  id = "acceptance-policy"
  name = "Acceptance policy"
  description = %q
  evaluate_on = ["prompt"]
  action = "block"
  conditions = { field = "request.prompt", op = "contains", value = "secret" }
}
`, server.URL, description)
		if err := os.WriteFile(filepath.Join(work, "main.tf"), []byte(hcl), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := []string{"TF_CLI_CONFIG_FILE=" + rc, "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1"}
	writeConfig("revision one")
	planPath := filepath.Join(work, "reviewed.tfplan")
	runAcceptanceCommand(t, terraform, []string{"plan", "-out=" + planPath, "-input=false", "-no-color"}, work, env)
	runAcceptanceCommand(t, terraform, []string{"apply", "-input=false", "-no-color", planPath}, work, env)
	if output := runAcceptanceCommand(t, terraform, []string{"plan", "-detailed-exitcode", "-input=false", "-no-color"}, work, env); !strings.Contains(output, "No changes") {
		t.Fatalf("no-op plan was not stable:\n%s", output)
	}
	runRefreshOnlyNoChanges(t, terraform, work, env)
	writeConfig("revision two")
	runAcceptanceCommand(t, terraform, []string{"plan", "-out=" + planPath, "-input=false", "-no-color"}, work, env)
	runAcceptanceCommand(t, terraform, []string{"apply", "-input=false", "-no-color", planPath}, work, env)
	runAcceptanceCommand(t, terraform, []string{"destroy", "-auto-approve", "-input=false", "-no-color"}, work, env)
	// A safe destroy is a tombstone. Reapplying from the same authenticated
	// workspace recovers it as a forward revision instead of reusing identity or
	// losing history.
	runAcceptanceCommand(t, terraform, []string{"apply", "-auto-approve", "-input=false", "-no-color"}, work, env)
	if output := runAcceptanceCommand(t, terraform, []string{"plan", "-detailed-exitcode", "-input=false", "-no-color"}, work, env); !strings.Contains(output, "No changes") {
		t.Fatalf("recovered no-op plan was not stable:\n%s", output)
	}
	runAcceptanceCommand(t, terraform, []string{"destroy", "-auto-approve", "-input=false", "-no-color"}, work, env)

	mu.Lock()
	defer mu.Unlock()
	if policy != nil || writes != 3 || deletes != 2 || planCalls < 3 || tombstoneRevision != 3 {
		t.Fatalf("lifecycle counts policy=%v plans=%d writes=%d deletes=%d", policy != nil, planCalls, writes, deletes)
	}
}

// TestTerraformCLIAllPolicySchemas asks the real Terraform planner to expand,
// validate, and protocol-encode every public policy resource. This is stronger
// than parsing HCL: it catches provider schema drift, null/unknown mistakes, and
// cross-field validation regressions before any API mutation can occur.
func TestTerraformCLIAllPolicySchemas(t *testing.T) {
	terraform := strings.TrimSpace(os.Getenv("FORGE_TERRAFORM_CLI"))
	if terraform == "" {
		t.Skip("set FORGE_TERRAFORM_CLI to a Terraform or OpenTofu executable")
	}
	var mu sync.Mutex
	stored := map[string]*acceptanceStoredPolicy{}
	authority := acceptanceAuthorityState{PolicyID: "console-owned-policy", Revision: 1, ManagementMode: "forge"}
	var gatewayProfile map[string]any
	var gatewayRoutes []any
	mcpNetworks := mcpServerClientNetworksAPI{AllowedClientNetworks: []string{}}
	writes, deletes := 0, 0
	writeKeys := map[string]int{}
	authorityClaims, authorityReleases := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		path := strings.TrimPrefix(r.URL.Path, "/api/headless/v1/organizations/org.enterprise/")
		switch {
		case r.Method == http.MethodGet && path == "policy-contracts/capabilities":
			_, _ = w.Write([]byte(`{"policySchemaVersion":"forge.policy.families.v1","regoLanguageVersion":"forge.rego.v1","regoCompilerFingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","terraformPolicyProtocol":"forge.terraform.policy.v1","terraformGatewayProtocol":"forge.terraform.llm-gateway-plan.v1","terraformOwnershipBinding":"service_account_principal"}`))
		case r.Method == http.MethodPost && path == "policy-code/rego/validate":
			var body struct {
				Module string `json:"module"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, `{"error":"invalid Rego request"}`, http.StatusBadRequest)
				return
			}
			digest := sha256.Sum256([]byte(body.Module))
			_, _ = fmt.Fprintf(w, `{"valid":true,"languageVersion":"forge.rego.v1","sourceSha256":"%x","compilerFingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","diagnostics":[]}`, digest)
		case r.Method == http.MethodPost && path == "policy-plans/validate":
			_, _ = fmt.Fprintf(w, `{"valid":true,"validationToken":%q,"schemaVersion":"forge.policy.families.v1","compilerFingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`, acceptanceToken(1))
		case r.Method == http.MethodGet && path == "policy-authority/console-owned-policy":
			mu.Lock()
			defer mu.Unlock()
			writeAcceptanceAuthority(w, authority)
		case r.Method == http.MethodPost && path == "policy-authority/console-owned-policy/claim":
			var body struct {
				ExpectedRevision int64  `json:"expectedRevision"`
				ManagerID        string `json:"managerId"`
				ManagerInstance  string `json:"managerInstance"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, `{"error":"invalid authority claim"}`, http.StatusBadRequest)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if authority.ManagementMode != "forge" || body.ExpectedRevision != authority.Revision || body.ManagerID != "security-policy-repository" || body.ManagerInstance != "production" {
				http.Error(w, `{"error":"invalid authority claim"}`, http.StatusConflict)
				return
			}
			authority.ManagementMode = "terraform"
			authority.ManagerID = body.ManagerID
			authority.ManagerInstance = body.ManagerInstance
			authorityClaims++
			writeAcceptanceAuthority(w, authority)
		case r.Method == http.MethodPost && path == "policy-authority/console-owned-policy/release":
			var body struct {
				ExpectedRevision int64 `json:"expectedRevision"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, `{"error":"invalid authority release"}`, http.StatusBadRequest)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if authority.ManagementMode != "terraform" || body.ExpectedRevision != authority.Revision {
				http.Error(w, `{"error":"invalid authority release"}`, http.StatusConflict)
				return
			}
			authority.ManagementMode = "forge"
			authority.ManagerID = ""
			authority.ManagerInstance = ""
			authorityReleases++
			w.WriteHeader(http.StatusNoContent)
		case path == "mcp-registry/mcri_github/allowed-client-networks":
			mu.Lock()
			defer mu.Unlock()
			if r.Header.Get("X-Forge-Terraform-Manager") != "security-policy-repository" ||
				r.Header.Get("X-Forge-Terraform-Instance") != "production" {
				http.Error(w, `{"error":"unexpected Terraform owner"}`, http.StatusConflict)
				return
			}
			switch r.Method {
			case http.MethodPut:
				var body mcpServerClientNetworksAPI
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.AllowedClientNetworks == nil {
					http.Error(w, `{"error":"invalid network list"}`, http.StatusBadRequest)
					return
				}
				mcpNetworks.AllowedClientNetworks = body.AllowedClientNetworks
				mcpNetworks.AllowedClientNetworksManaged = true
			case http.MethodDelete:
				mcpNetworks.AllowedClientNetworksManaged = false
			case http.MethodGet:
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_ = json.NewEncoder(w).Encode(mcpNetworks)
		case r.Method == http.MethodPost && path == "llm-gateway/plans/validate":
			var plan struct {
				ExpectedVersion int64 `json:"expectedVersion"`
			}
			if err := json.NewDecoder(r.Body).Decode(&plan); err != nil {
				http.Error(w, `{"error":"invalid gateway plan"}`, http.StatusBadRequest)
				return
			}
			claims, _ := json.Marshal(map[string]any{"expectedVersion": plan.ExpectedVersion})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"valid": true, "validationToken": base64.RawURLEncoding.EncodeToString(claims) + ".signature", "planSha256": strings.Repeat("a", 64),
				"schemaVersion": "forge.terraform.llm-gateway-plan.v1", "expiresAt": time.Now().Add(10 * time.Minute),
			})
		case r.Method == http.MethodPost && path == "llm-gateway/access-profiles/save":
			var body struct {
				Profile         map[string]any `json:"profile"`
				Routes          []any          `json:"routes"`
				ExpectedVersion int            `json:"expectedVersion"`
				ValidationToken string         `json:"validationToken"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, `{"error":"invalid gateway profile"}`, http.StatusBadRequest)
				return
			}
			if body.ValidationToken == "" || len(body.Profile["policyHooks"].([]any)) != 3 || len(body.Routes) != 1 || len(body.Routes[0].(map[string]any)["policyHooks"].([]any)) != 3 {
				http.Error(w, fmt.Sprintf(`{"error":"gateway hooks were not preserved","profile":%q,"routes":%q}`, body.Profile, body.Routes), http.StatusBadRequest)
				return
			}
			mu.Lock()
			if _, configured := body.Profile["allowedClientNetworks"]; !configured && gatewayProfile != nil {
				body.Profile["allowedClientNetworks"] = gatewayProfile["allowedClientNetworks"]
			}
			if body.Profile["routingKey"] == "" {
				body.Profile["routingKey"] = body.Profile["id"]
			}
			gatewayProfile = body.Profile
			gatewayProfile["version"] = float64(body.ExpectedVersion + 1)
			gatewayProfile["managementMode"] = "terraform"
			gatewayProfile["managerId"] = "security-policy-repository"
			gatewayProfile["managerInstance"] = "production"
			gatewayRoutes = body.Routes
			for index, rawRoute := range gatewayRoutes {
				route, _ := rawRoute.(map[string]any)
				if route["providerId"] != "lgwp_test" || route["trafficPercentage"] == nil {
					http.Error(w, `{"error":"canonical provider route fields were not preserved"}`, http.StatusBadRequest)
					mu.Unlock()
					return
				}
				route["id"] = fmt.Sprintf("lgwr_test_%d", index)
				route["accessProfileId"] = gatewayProfile["id"]
			}
			writes++
			response := map[string]any{"accessProfile": gatewayProfile, "routes": gatewayRoutes}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(response)
		case r.Method == http.MethodGet && path == "llm-gateway":
			mu.Lock()
			response := map[string]any{"providers": []any{map[string]any{"id": "lgwp_test", "displayName": "Test OpenAI"}}, "serviceAccounts": []any{map[string]any{"id": "lgwsa_production", "name": "Production agent"}}, "accessProfiles": []any{}, "routes": []any{}}
			if gatewayProfile != nil {
				response = map[string]any{"providers": []any{map[string]any{"id": "lgwp_test", "displayName": "Test OpenAI"}}, "serviceAccounts": []any{map[string]any{"id": "lgwsa_production", "name": "Production agent"}}, "accessProfiles": []any{gatewayProfile}, "routes": gatewayRoutes}
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(response)
		case r.Method == http.MethodDelete && strings.HasPrefix(path, "llm-gateway/access-profiles/"):
			if r.URL.Query().Get("expectedVersion") == "" {
				http.Error(w, `{"error":"expectedVersion is required"}`, http.StatusBadRequest)
				return
			}
			mu.Lock()
			gatewayProfile, gatewayRoutes = nil, nil
			deletes++
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case isAcceptancePolicyPath(path):
			handleAcceptancePolicyCRUD(w, r, path, &mu, stored, &writes, &deletes, writeKeys)
		default:
			http.Error(w, fmt.Sprintf(`{"error":"unexpected %s %s"}`, r.Method, path), http.StatusNotFound)
		}
	}))
	defer server.Close()

	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	providerBinary := filepath.Join(binDir, "terraform-provider-forge")
	runAcceptanceCommand(t, "go", []string{"build", "-o", providerBinary, "./tools/terraform-provider-forge"}, repositoryRoot(t), nil)
	rc := filepath.Join(root, "terraform.rc")
	if err := os.WriteFile(rc, []byte(fmt.Sprintf("provider_installation {\n  dev_overrides {\n    \"a37ai/forge\" = %q\n  }\n  direct {}\n}\n", binDir)), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(repositoryRoot(t), "tools/terraform-provider-forge/testdata/cli/main.tf"))
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.ReplaceAll(string(raw), "http://127.0.0.1:18080", server.URL))
	work := filepath.Join(root, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "main.tf"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	env := []string{"TF_CLI_CONFIG_FILE=" + rc, "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1"}
	planPath := filepath.Join(work, "all-schemas.tfplan")
	runAcceptanceCommand(t, terraform, []string{"plan", "-out=" + planPath, "-input=false", "-no-color"}, work, env)
	runAcceptanceCommand(t, terraform, []string{"apply", "-input=false", "-no-color", planPath}, work, env)
	mu.Lock()
	resourceDefinitions := map[string]map[string]any{}
	for _, id := range []string{"production-database-deletes", "resource-matrix-allow", "resource-matrix-review", "resource-matrix-redact", "resource-matrix-filter", "resource-matrix-approval"} {
		item := stored["resource-policies/"+id]
		if item == nil {
			mu.Unlock()
			t.Fatalf("Resource action %s was not created", id)
		}
		resourceDefinitions[id] = item.Definition
	}
	if !mcpNetworks.AllowedClientNetworksManaged || !reflect.DeepEqual(mcpNetworks.AllowedClientNetworks, []string{"203.0.113.0/24"}) ||
		!reflect.DeepEqual(gatewayProfile["allowedClientNetworks"], []any{"2001:db8:1::/48"}) {
		mu.Unlock()
		t.Fatal("network restrictions were not applied")
	}
	mu.Unlock()
	if object(resourceDefinitions["resource-matrix-allow"]["logic"])["module"] == nil || resourceDefinitions["resource-matrix-review"]["conditions"] == nil || resourceDefinitions["production-database-deletes"]["conditions"] == nil {
		t.Fatal("Resource allow, block, and review did not preserve native/Rego authoring")
	}
	redactDefinition := resourceDefinitions["resource-matrix-redact"]
	if redactDefinition["dataTarget"] != "postgres_result" || object(redactDefinition["redaction"])["replacement"] != "[REDACTED]" {
		t.Fatalf("Resource redaction was not preserved: %+v", redactDefinition)
	}
	filterDefinition := resourceDefinitions["resource-matrix-filter"]
	if filterDefinition["dataTarget"] != "http_response_body" || object(filterDefinition["filter"])["collectionPath"] != "$.records" || object(filterDefinition["logic"])["module"] == nil {
		t.Fatalf("Resource filter was not preserved: %+v", filterDefinition)
	}
	approvalDefinition := resourceDefinitions["resource-matrix-approval"]
	if object(approvalDefinition["approval"])["mode"] != "admin_approval" || object(approvalDefinition["logic"])["module"] == nil {
		t.Fatalf("Resource approval was not preserved: %+v", approvalDefinition)
	}
	if output := runAcceptanceCommand(t, terraform, []string{"plan", "-detailed-exitcode", "-input=false", "-no-color"}, work, env); !strings.Contains(output, "No changes") {
		t.Fatalf("all-resource no-op plan was not stable:\n%s", output)
	}
	runRefreshOnlyNoChanges(t, terraform, work, env)

	// Exercise import on every GA policy resource through the real CLI and
	// provider Read path. Import must converge without an implicit authority
	// claim or a follow-up mutation.
	for _, imported := range []struct {
		address string
		id      string
	}{
		{"forge_content_policy.allow", "matrix-allow"},
		{"forge_access_policy.unmanaged_device", "unmanaged-device"},
		{"forge_resource_policy.production_database_deletes", "production-database-deletes"},
		{"forge_resource_policy.allow_health", "resource-matrix-allow"},
		{"forge_resource_policy.review_exports", "resource-matrix-review"},
		{"forge_resource_policy.redact_database_results", "resource-matrix-redact"},
		{"forge_resource_policy.filter_api_response", "resource-matrix-filter"},
		{"forge_resource_policy.approve_database_writes", "resource-matrix-approval"},
		{"forge_mcp_acl.github_write", "github-write"},
		{"forge_mcp_server_client_networks.github", "mcri_github"},
		{"forge_llm_gateway_access_profile.production", "production-routing"},
		{"forge_skill_acl.production_deploy", "production-deploy"},
	} {
		runAcceptanceCommand(t, terraform, []string{"state", "rm", imported.address}, work, env)
		runAcceptanceCommand(t, terraform, []string{"import", "-input=false", "-no-color", imported.address, imported.id}, work, env)
	}
	if output := runAcceptanceCommand(t, terraform, []string{"plan", "-detailed-exitcode", "-input=false", "-no-color"}, work, env); !strings.Contains(output, "No changes") {
		t.Fatalf("imported GA resources did not converge:\n%s", output)
	}

	// Update one instance of every GA resource shape.
	updated := string(raw)
	for before, after := range map[string]string{
		`name        = "Allow reviewed prompt"`:             `name        = "Allow reviewed prompt updated"`,
		`name                  = "Block unmanaged devices"`: `name                  = "Block unmanaged devices updated"`,
		`name        = "Block production database deletes"`: `name        = "Block production database deletes updated"`,
		`name   = "Restrict GitHub write tools"`:            `name   = "Restrict GitHub write tools updated"`,
		`skill  = "deploy-production"`:                      `skill  = "deploy-production-updated"`,
		`["203.0.113.0/24"]`:                                `["203.0.113.10"]`,
	} {
		if !strings.Contains(updated, before) {
			t.Fatalf("acceptance fixture missing update target %q", before)
		}
		updated = strings.Replace(updated, before, after, 1)
	}
	if err := os.WriteFile(filepath.Join(work, "main.tf"), []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	runAcceptanceCommand(t, terraform, []string{"plan", "-out=" + planPath, "-input=false", "-no-color"}, work, env)
	runAcceptanceCommand(t, terraform, []string{"apply", "-input=false", "-no-color", planPath}, work, env)

	// Simulate remote drift below the API authority boundary, refresh it into
	// state with an exact detailed-exitcode=2 assertion, then prove a normal
	// plan repairs all four GA resources.
	mu.Lock()
	mcpNetworks.AllowedClientNetworks = []string{"192.0.2.0/24"}
	gatewayProfile["allowedClientNetworks"] = []any{"2001:db8:2::/48"}
	for _, key := range []string{
		"content-policies/matrix-allow",
		"access-policies/unmanaged-device",
		"resource-policies/production-database-deletes",
		"content-policies/github-write",
		"skill-acls/production-deploy",
	} {
		item := stored[key]
		if item == nil {
			mu.Unlock()
			t.Fatalf("acceptance drift target %s was not stored", key)
		}
		if key == "skill-acls/production-deploy" {
			item.Definition["effect"] = "block"
		} else {
			item.Definition["name"] = "out-of-band drift"
		}
		item.Revision++
	}
	mu.Unlock()
	refreshPlan := filepath.Join(work, "refresh-only.tfplan")
	refreshOutput := runAcceptanceCommandExpectExitCode(t, terraform, []string{"plan", "-refresh-only", "-detailed-exitcode", "-out=" + refreshPlan, "-input=false", "-no-color"}, work, env, 2)
	if !strings.Contains(refreshOutput, "Objects have changed outside of ") {
		t.Fatalf("refresh-only plan did not report remote drift:\n%s", refreshOutput)
	}
	runAcceptanceCommand(t, terraform, []string{"apply", "-input=false", "-no-color", refreshPlan}, work, env)
	repairOutput := runAcceptanceCommandExpectExitCode(t, terraform, []string{"plan", "-detailed-exitcode", "-out=" + planPath, "-input=false", "-no-color"}, work, env, 2)
	if !strings.Contains(repairOutput, "Plan:") {
		t.Fatalf("normal plan did not report drift repair:\n%s", repairOutput)
	}
	runAcceptanceCommand(t, terraform, []string{"apply", "-input=false", "-no-color", planPath}, work, env)
	if output := runAcceptanceCommand(t, terraform, []string{"plan", "-detailed-exitcode", "-input=false", "-no-color"}, work, env); !strings.Contains(output, "No changes") {
		t.Fatalf("repaired GA resources did not converge:\n%s", output)
	}
	mu.Lock()
	repaired := map[string]any{
		"content":  stored["content-policies/matrix-allow"].Definition["name"],
		"access":   stored["access-policies/unmanaged-device"].Definition["name"],
		"resource": stored["resource-policies/production-database-deletes"].Definition["name"],
		"mcp":      stored["content-policies/github-write"].Definition["name"],
		"skill":    stored["skill-acls/production-deploy"].Definition["effect"],
	}
	if !mcpNetworks.AllowedClientNetworksManaged || !reflect.DeepEqual(mcpNetworks.AllowedClientNetworks, []string{"203.0.113.10/32"}) ||
		!reflect.DeepEqual(gatewayProfile["allowedClientNetworks"], []any{"2001:db8:1::/48"}) {
		mu.Unlock()
		t.Fatal("network restrictions did not converge after drift")
	}
	mu.Unlock()
	expectedRepairs := map[string]any{
		"content":  "Allow reviewed prompt updated",
		"access":   "Block unmanaged devices updated",
		"resource": "Block production database deletes updated",
		"mcp":      "Restrict GitHub write tools updated",
		"skill":    "allow",
	}
	if !reflect.DeepEqual(repaired, expectedRepairs) {
		t.Fatalf("GA drift repair mismatch got=%+v want=%+v", repaired, expectedRepairs)
	}
	// A profile edit can omit the list; only an explicit empty set clears it.
	const configuredNetworks = `  allowed_client_networks = ["2001:db8:1::/48"]`
	for _, test := range []struct {
		name string
		hcl  string
		want []any
	}{
		{"preserve", "", []any{"2001:db8:1::/48"}},
		{"clear", "  allowed_client_networks = []", []any{}},
	} {
		config := strings.Replace(updated, configuredNetworks, test.hcl, 1)
		config = strings.Replace(config, `"Production routing"`, fmt.Sprintf("%q", "Production routing "+test.name), 1)
		if err := os.WriteFile(filepath.Join(work, "main.tf"), []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
		runAcceptanceCommand(t, terraform, []string{"apply", "-auto-approve", "-input=false", "-no-color"}, work, env)
		mu.Lock()
		got := gatewayProfile["allowedClientNetworks"]
		mu.Unlock()
		if !reflect.DeepEqual(got, test.want) {
			t.Fatalf("%s network list = %#v, want %#v", test.name, got, test.want)
		}
	}

	runAcceptanceCommand(t, terraform, []string{"destroy", "-auto-approve", "-input=false", "-no-color"}, work, env)
	mu.Lock()
	defer mu.Unlock()
	if mcpNetworks.AllowedClientNetworksManaged || !reflect.DeepEqual(mcpNetworks.AllowedClientNetworks, []string{"203.0.113.10/32"}) {
		t.Fatalf("Terraform destroy did not release ownership and preserve the MCP list: %+v", mcpNetworks)
	}
	if len(stored) != 0 || gatewayProfile != nil || writes != 35 || deletes != 22 || authority.ManagementMode != "forge" || authority.ManagerID != "" || authority.ManagerInstance != "" || authorityClaims != 1 || authorityReleases != 1 {
		t.Fatalf("all-resource lifecycle stores=%d writes=%d writeKeys=%+v deletes=%d authority=%+v claims=%d releases=%d", len(stored), writes, writeKeys, deletes, authority, authorityClaims, authorityReleases)
	}
}

func TestTerraformCLIRejectsRemovedGatewaySyntaxBeforeAPIMutation(t *testing.T) {
	terraform := strings.TrimSpace(os.Getenv("FORGE_TERRAFORM_CLI"))
	if terraform == "" {
		t.Skip("set FORGE_TERRAFORM_CLI to a Terraform or OpenTofu executable")
	}
	root := t.TempDir()
	binDir := filepath.Join(root, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	providerBinary := filepath.Join(binDir, "terraform-provider-forge")
	runAcceptanceCommand(t, "go", []string{"build", "-o", providerBinary, "./tools/terraform-provider-forge"}, repositoryRoot(t), nil)
	rc := filepath.Join(root, "terraform.rc")
	if err := os.WriteFile(rc, []byte(fmt.Sprintf("provider_installation {\n  dev_overrides {\n    \"a37ai/forge\" = %q\n  }\n  direct {}\n}\n", binDir)), 0o600); err != nil {
		t.Fatal(err)
	}
	env := []string{"TF_CLI_CONFIG_FILE=" + rc, "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1"}
	cases := map[string]string{
		"subject_bindings_json": `subject_bindings_json = "{}"`,
		"model_selectors_json":  `model_selectors_json = "{}"`,
		"subject_binding": `subject_binding {
    subject_kind = "group"
    subject_id   = "Engineering"
  }`,
		"route_weight": `route {
    provider                = "OpenAI"
    name                    = "Primary"
    requested_model_pattern = "gpt-*"
    api_surface             = "openai_chat_completions"
    weight                  = 100
  }`,
	}
	for name, removedSyntax := range cases {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			hcl := fmt.Sprintf(`terraform {
  required_providers { forge = { source = "a37ai/forge" } }
}
provider "forge" {
  endpoint         = "https://api.invalid"
  organization_id = "org.acceptance"
  api_token        = "unused"
  manager_id       = "security-repository"
  manager_instance = "production"
}
resource "forge_llm_gateway_access_profile" "test" {
  id   = "removed-syntax"
  name = "Removed syntax"
  %s
}
`, removedSyntax)
			if err := os.WriteFile(filepath.Join(work, "main.tf"), []byte(hcl), 0o600); err != nil {
				t.Fatal(err)
			}
			output := runAcceptanceCommandExpectExitCode(t, terraform, []string{"validate", "-no-color"}, work, env, 1)
			if !strings.Contains(output, "Unsupported argument") && !strings.Contains(output, "Unsupported block type") {
				t.Fatalf("removed syntax was not rejected by the provider schema:\n%s", output)
			}
		})
	}
}

func writeAcceptanceAuthority(w http.ResponseWriter, authority acceptanceAuthorityState) {
	item := map[string]any{
		"id":              authority.PolicyID,
		"currentRevision": authority.Revision,
		"managementMode":  authority.ManagementMode,
		"managerId":       nil,
		"managerInstance": nil,
	}
	if authority.ManagerID != "" {
		item["managerId"] = authority.ManagerID
	}
	if authority.ManagerInstance != "" {
		item["managerInstance"] = authority.ManagerInstance
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"item": item})
}

func isAcceptancePolicyPath(path string) bool {
	for _, collection := range []string{"content-policies", "access-policies", "resource-policies", "skill-acls"} {
		if path == collection || strings.HasPrefix(path, collection+"/") {
			return true
		}
	}
	return false
}

func handleAcceptancePolicyCRUD(w http.ResponseWriter, r *http.Request, path string, mu *sync.Mutex, stored map[string]*acceptanceStoredPolicy, writes, deletes *int, writeKeys map[string]int) {
	parts := strings.Split(path, "/")
	collection := parts[0]
	key := path
	if r.Method == http.MethodPost && len(parts) == 1 || r.Method == http.MethodPut && len(parts) == 2 {
		var body struct {
			Definition       map[string]any `json:"definition"`
			SourceRef        map[string]any `json:"sourceRef"`
			ExpectedRevision int64          `json:"expectedRevision"`
			ValidationToken  string         `json:"validationToken"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ValidationToken == "" {
			http.Error(w, `{"error":"invalid mutation"}`, http.StatusBadRequest)
			return
		}
		id, _ := body.Definition["id"].(string)
		key = collection + "/" + id
		mu.Lock()
		defer mu.Unlock()
		current := stored[key]
		if current == nil && body.ExpectedRevision != 0 || current != nil && body.ExpectedRevision != current.Revision {
			http.Error(w, `{"error":"stale revision"}`, http.StatusConflict)
			return
		}
		revision := int64(1)
		if current != nil {
			revision = current.Revision + 1
		}
		stored[key] = &acceptanceStoredPolicy{Definition: body.Definition, SourceRef: body.SourceRef, Revision: revision}
		*writes++
		writeKeys[key]++
		writeAcceptancePolicyForCollection(w, collection, stored[key])
		return
	}
	if len(parts) != 2 {
		http.Error(w, `{"error":"invalid resource path"}`, http.StatusNotFound)
		return
	}
	mu.Lock()
	defer mu.Unlock()
	current := stored[key]
	switch r.Method {
	case http.MethodGet:
		if current == nil {
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
			return
		}
		writeAcceptancePolicyForCollection(w, collection, current)
	case http.MethodDelete:
		if r.URL.Query().Get("expectedRevision") == "" {
			http.Error(w, `{"error":"expectedRevision is required"}`, http.StatusBadRequest)
			return
		}
		delete(stored, key)
		*deletes++
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
	}
}

func writeAcceptancePolicyForCollection(w http.ResponseWriter, collection string, policy *acceptanceStoredPolicy) {
	family := map[string]string{"content-policies": "content", "access-policies": "access", "resource-policies": "resource", "skill-acls": "skill_acl"}[collection]
	raw, _ := json.Marshal(policy.Definition)
	id, _ := policy.Definition["id"].(string)
	_ = json.NewEncoder(w).Encode(map[string]any{"item": map[string]any{
		"id": id, "family": family, "currentRevision": policy.Revision,
		"definitionSha256": fmt.Sprintf("%x", sha256.Sum256(raw)), "definition": policy.Definition,
		"sourceRef": policy.SourceRef, "managementMode": "terraform",
		"managerId": "security-policy-repository", "managerInstance": "production",
	}})
}

func writeAcceptancePolicy(w http.ResponseWriter, policy *acceptanceStoredPolicy) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"item": map[string]any{
			"id":               "acceptance-policy",
			"family":           "content",
			"currentRevision":  policy.Revision,
			"definitionSha256": fmt.Sprintf("%064x", policy.Revision),
			"definition":       policy.Definition,
			"sourceRef":        policy.SourceRef,
			"managementMode":   "terraform",
			"managerId":        "ga-repository",
			"managerInstance":  "acceptance",
		},
	})
}

func runAcceptanceCommand(t *testing.T, name string, args []string, dir string, extraEnv []string) string {
	t.Helper()
	command := exec.Command(name, args...)
	command.Dir = dir
	command.Env = append(os.Environ(), extraEnv...)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, output)
	}
	return string(output)
}

func runAcceptanceCommandExpectExitCode(t *testing.T, name string, args []string, dir string, extraEnv []string, expected int) string {
	t.Helper()
	command := exec.Command(name, args...)
	command.Dir = dir
	command.Env = append(os.Environ(), extraEnv...)
	output, err := command.CombinedOutput()
	if expected == 0 && err == nil {
		return string(output)
	}
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) || exitError.ExitCode() != expected {
		t.Fatalf("%s %s: expected exit %d, got %v\n%s", name, strings.Join(args, " "), expected, err, output)
	}
	return string(output)
}

func runRefreshOnlyNoChanges(t *testing.T, terraform, dir string, extraEnv []string) {
	t.Helper()
	args := []string{"plan", "-refresh-only", "-detailed-exitcode", "-input=false", "-no-color"}
	command := exec.Command(terraform, args...)
	command.Dir = dir
	command.Env = append(os.Environ(), extraEnv...)
	output, err := command.CombinedOutput()
	if !strings.Contains(string(output), "No changes") {
		t.Fatalf("%s %s did not report a refresh-only no-op: %v\n%s", terraform, strings.Join(args, " "), err, output)
	}
	if err == nil {
		return
	}
	// Terraform 1.13 returns detailed-exitcode=2 under provider development
	// overrides even while its authoritative plan output says "No changes".
	// Accept only that exact combination; any rendered drift still fails here.
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) || exitError.ExitCode() != 2 {
		t.Fatalf("%s %s: expected exit 0 or no-change exit 2, got %v\n%s", terraform, strings.Join(args, " "), err, output)
	}
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// Each validation simulates a different expiration bucket. The write must
// present the latest authorization, even for an older saved plan.
func acceptanceToken(bucket int) string {
	claims := fmt.Sprintf(`{"v":"forge.terraform.policy-plan.v1","org":"org","family":"content","policy":"p","revision":1,"manager":"mgr","instance":"inst","principal":"acceptance","definitionSha256":"resolved","sourceRefSha256":"refs","schemaVersion":"schema","compilerFingerprint":"compiler","expiresAt":%d}`, 1800000000+bucket*60)
	return base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".signature"
}
