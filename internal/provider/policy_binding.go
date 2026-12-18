package provider

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// policyBinding is a comparison key, never authorization. Keep every v1 claim
// (including the resolved selectors, principal and compiler) except expiry.
// Forge verifies the fresh signature and all claims again on the write.
func policyBinding(token string) (string, error) {
	payload, signature, ok := strings.Cut(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	var claims map[string]json.RawMessage
	if !ok || signature == "" || err != nil || json.Unmarshal(raw, &claims) != nil || string(claims["v"]) != `"forge.terraform.policy-plan.v1"` {
		return "", errors.New("invalid Forge policy plan binding")
	}
	for _, key := range []string{"org", "family", "policy", "manager", "instance", "principal", "definitionSha256", "sourceRefSha256", "schemaVersion", "compilerFingerprint"} {
		var value string
		if json.Unmarshal(claims[key], &value) != nil || value == "" {
			return "", fmt.Errorf("missing Forge plan claim %s", key)
		}
	}
	var revision, expiry *int64
	if json.Unmarshal(claims["revision"], &revision) != nil || revision == nil || *revision < 0 || json.Unmarshal(claims["expiresAt"], &expiry) != nil || expiry == nil || *expiry <= 0 {
		return "", errors.New("invalid Forge plan revision or expiry")
	}
	delete(claims, "expiresAt")
	canonical, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("v1:%x", sha256.Sum256(canonical)), nil
}

func (c *Client) reviewedPolicyToken(ctx context.Context, family string, definition, sourceRef any, revision int64, reviewed string) (string, error) {
	validation, err := c.ValidatePolicyPlan(ctx, family, definition, sourceRef, revision)
	if err != nil {
		return "", err
	}
	binding, err := policyBinding(validation.ValidationToken)
	if err != nil {
		return "", err
	}
	// An unknown resource ID can defer the first validation until apply.
	if reviewed != "" && reviewed != binding {
		return "", errors.New("Forge policy, resolved scope, authority or compiler changed since review. Create a new Terraform plan")
	}
	return validation.ValidationToken, nil
}
