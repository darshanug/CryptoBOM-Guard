package main

import (
	"strings"
	"testing"
)

func TestValidateFinding(t *testing.T) {
	valid := Finding{
		ID:       "TLS-001",
		Service:  "go",
		Host:     "example.com",
		Port:     443,
		Issue:    "TLS 1.0 enabled",
		Severity: "high",
	}

	if err := validateFinding(valid); err != nil {
		t.Fatalf("valid finding rejected: %v", err)
	}

	invalid := valid
	invalid.Port = 70000

	if err := validateFinding(invalid); err == nil {
		t.Fatal("expected invalid port to be rejected")
	}

	invalid = valid
	invalid.Service = "python"

	if err := validateFinding(invalid); err == nil {
		t.Fatal("expected unsupported service to be rejected")
	}
}

func TestDetermineRemediation(t *testing.T) {
	tests := []struct {
		name     string
		finding  Finding
		expected string
	}{
		{
			name: "legacy TLS",
			finding: Finding{
				Issue: "TLS 1.0 enabled",
			},
			expected: "legacy_protocol",
		},
		{
			name: "weak cipher",
			finding: Finding{
				Issue: "Weak cipher suite detected",
			},
			expected: "weak_cipher",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := determineRemediation(test.finding)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if result.Type != test.expected {
				t.Fatalf("expected %s, got %s",
					test.expected, result.Type)
			}
		})
	}
}

func TestHybridGroupsInTemplates(t *testing.T) {
	groups := []string{
		"X25519MLKEM768",
		"SecP256r1MLKEM768",
		"SecP384r1MLKEM1024",
	}

	templates := map[string]string{
		"Go":     goTemplate,
		"Nginx":  nginxTemplate,
		"Apache": apacheTemplate,
	}

	for service, template := range templates {
		for _, group := range groups {
			if !strings.Contains(template, group) {
				t.Errorf("%s template missing hybrid group %s",
					service, group)
			}
		}
	}
}

func TestJavaTLSProtocols(t *testing.T) {
	if !strings.Contains(javaTemplate, "TLSv1.3") {
		t.Error("Java template missing TLS 1.3")
	}

	if !strings.Contains(javaTemplate, "TLSv1.2") {
		t.Error("Java template missing TLS 1.2")
	}
}

func TestBuildConfiguration(t *testing.T) {
	finding := Finding{
		Service: "apache",
		Host:    "example.com",
	}

	remediation := Remediation{
		Type: "weak_cipher",
	}

	result := buildConfiguration(finding, remediation, apacheTemplate)

	if !strings.Contains(result, "ECDHE+AESGCM") {
		t.Error("Apache weak-cipher remediation was not applied")
	}

	if !strings.Contains(result, "X25519MLKEM768") {
		t.Error("Apache hybrid group configuration was lost")
	}
}
