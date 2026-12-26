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

	approvedCiphers := []string{
		"ECDHE-ECDSA-AES128-GCM-SHA256",
		"ECDHE-RSA-AES128-GCM-SHA256",
		"ECDHE-ECDSA-AES256-GCM-SHA384",
		"ECDHE-RSA-AES256-GCM-SHA384",
		"TLS_AES_128_GCM_SHA256",
		"TLS_AES_256_GCM_SHA384",
		"TLS_CHACHA20_POLY1305_SHA256",
	}

	for _, cipher := range approvedCiphers {
		if !strings.Contains(result, cipher) {
			t.Errorf("Apache configuration missing approved cipher %s", cipher)
		}
	}

	if strings.Contains(result, "SSLCipherSuite HIGH:") {
		t.Error("Apache configuration still uses the broad HIGH cipher policy")
	}

	if !strings.Contains(result, "X25519MLKEM768") {
		t.Error("Apache hybrid group configuration was lost")
	}
}

func TestNormalizeTLSCommonFinding(t *testing.T) {
	report := FindingReport{
		Findings: []Finding{
			{
				Source:    "TLS",
				Host:      "example.com:443",
				Algorithm: "AES",
				Severity:  "unknown",
				KeySize:   intPointer(256),
			},
		},
	}

	normalizeFindings(&report)

	finding := report.Findings[0]

	if finding.Source != "tls" {
		t.Errorf("expected source tls, got %s", finding.Source)
	}

	if finding.Host != "example.com" {
		t.Errorf("expected host example.com, got %s", finding.Host)
	}

	if finding.Port != 443 {
		t.Errorf("expected port 443, got %d", finding.Port)
	}

	if finding.Algorithm != "AES" {
		t.Errorf("expected AES, got %s", finding.Algorithm)
	}

	if finding.ID != "COMMON-001" {
		t.Errorf("unexpected generated ID: %s", finding.ID)
	}

	if finding.KeySize == nil || *finding.KeySize != 256 {
		t.Error("key size was not preserved")
	}
}

func TestNormalizeStaticCommonFinding(t *testing.T) {
	report := FindingReport{
		Findings: []Finding{
			{
				Source:    "static",
				File:      stringPointer("app.py"),
				Line:      intPointer(15),
				Algorithm: "RSA",
				Library:   stringPointer("cryptography"),
				KeySize:   intPointer(2048),
				Severity:  "unknown",
			},
		},
	}

	normalizeFindings(&report)

	finding := report.Findings[0]

	if finding.File == nil || *finding.File != "app.py" {
		t.Error("file metadata was not preserved")
	}

	if finding.Line == nil || *finding.Line != 15 {
		t.Error("line metadata was not preserved")
	}

	if finding.Library == nil || *finding.Library != "cryptography" {
		t.Error("library metadata was not preserved")
	}

	if finding.Host != "" || finding.Port != 0 {
		t.Error("unexpected host or port for static finding")
	}

	if finding.RiskScore != nil {
		t.Error("unexpected risk score")
	}
}

func TestNormalizeDoesNotInventRemediation(t *testing.T) {
	report := FindingReport{
		Findings: []Finding{
			{
				Source:    "tls",
				Host:      "example.com:443",
				Algorithm: "AES",
				Severity:  "unknown",
				KeySize:   intPointer(256),
			},
		},
	}

	normalizeFindings(&report)

	finding := report.Findings[0]

	if finding.Service != "" {
		t.Fatal("adapter must not guess the target service")
	}

	if finding.Issue != "" {
		t.Fatal("adapter must not invent a vulnerability description")
	}

	if _, err := determineRemediation(finding); err == nil {
		t.Fatal("expected ambiguous finding to have no remediation rule")
	}
}

func TestNormalizePreservesRiskMetadata(t *testing.T) {
	score := 75.5

	report := FindingReport{
		Findings: []Finding{
			{
				Source:    "static",
				Severity:  "HIGH",
				Evidence:  "Weak cryptographic configuration",
				RiskScore: &score,
			},
		},
	}

	normalizeFindings(&report)

	finding := report.Findings[0]

	if finding.Severity != "high" {
		t.Errorf("expected normalized severity high, got %s", finding.Severity)
	}

	if finding.Evidence != "Weak cryptographic configuration" {
		t.Error("evidence was not preserved")
	}

	if finding.RiskScore == nil || *finding.RiskScore != 75.5 {
		t.Error("risk score was not preserved")
	}
}

func intPointer(value int) *int {
	return &value
}

func stringPointer(value string) *string {
	return &value
}
