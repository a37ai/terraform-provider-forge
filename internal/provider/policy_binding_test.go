package provider

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestPolicyBindingOnlyIgnoresExpiryAndSignature(t *testing.T) {
	token := acceptanceToken(1)
	want, err := policyBinding(token)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := policyBinding(acceptanceToken(1441)); err != nil || got != want {
		t.Fatalf("next day: %s %v", got, err)
	}
	payload, _, _ := strings.Cut(token, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(payload)
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	for key, prior := range claims {
		if key == "expiresAt" {
			continue
		}
		claims[key] = "changed"
		if key == "revision" {
			claims[key] = 2
		}
		blob, _ := json.Marshal(claims)
		got, err := policyBinding(base64.RawURLEncoding.EncodeToString(blob) + ".rotated")
		if err == nil && got == want {
			t.Errorf("binding ignored %s", key)
		}
		claims[key] = prior
	}
	for _, bad := range []string{"", "opaque", "e30.signature", payload + "."} {
		if _, err := policyBinding(bad); err == nil {
			t.Error("accepted malformed validation")
		}
	}
}
