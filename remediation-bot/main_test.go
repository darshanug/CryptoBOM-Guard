package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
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

func TestNormalizeTLSStripsMatchingHostPort(t *testing.T) {
	report := FindingReport{
		Findings: []Finding{
			{
				ID:       "TLS-127-0-0-1-8444-002F",
				Source:   "tls",
				Service:  "nginx",
				Host:     "127.0.0.1:8444",
				Port:     8444,
				Issue:    "TLS 1.0 enabled",
				Severity: "unknown",
			},
		},
	}

	normalizeFindings(&report)
	got := report.Findings[0]

	if got.Host != "127.0.0.1" {
		t.Fatalf("expected normalized host 127.0.0.1, got %q", got.Host)
	}
	if got.Port != 8444 {
		t.Fatalf("expected port 8444, got %d", got.Port)
	}
	if err := validateFinding(got); err != nil {
		t.Fatalf("expected normalized TLS finding to validate, got %v", err)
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

// TestServiceRemediationMatrix verifies legacy-protocol and weak-cipher
// remediation output for every supported service.
func TestServiceRemediationMatrix(t *testing.T) {
	templates := map[string]string{
		"nginx":  nginxTemplate,
		"apache": apacheTemplate,
		"go":     goTemplate,
		"java":   javaTemplate,
	}

	tests := []struct {
		name       string
		service    string
		issue      string
		expected   string
		configMark string
	}{
		{"Nginx legacy TLS", "nginx", "TLS 1.0 protocol detected", "legacy_protocol", "ssl_protocols TLSv1.2 TLSv1.3"},
		{"Apache legacy TLS", "apache", "TLS 1.0 protocol detected", "legacy_protocol", "SSLProtocol -all +TLSv1.2 +TLSv1.3"},
		{"Go legacy TLS", "go", "TLS 1.0 protocol detected", "legacy_protocol", "MinVersion: tls.VersionTLS12"},
		{"Java legacy TLS", "java", "TLS 1.0 protocol detected", "legacy_protocol", "TLSv1.3"},
		{"Nginx weak cipher", "nginx", "RC4 weak cipher detected", "weak_cipher", "ssl_ciphers"},
		{"Apache weak cipher", "apache", "3DES weak cipher detected", "weak_cipher", "SSLCipherSuite SSL"},
		{"Go weak cipher", "go", "RC4 weak cipher detected", "weak_cipher", "CipherSuites"},
		{"Java weak cipher", "java", "3DES weak cipher detected", "weak_cipher", "setCipherSuites"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			finding := Finding{
				Service: test.service,
				Host:    "test.example.com",
				Port:    443,
				Issue:   test.issue,
			}

			remediation, err := determineRemediation(finding)
			if err != nil {
				t.Fatalf("remediation classification failed: %v", err)
			}

			if remediation.Type != test.expected {
				t.Fatalf("expected remediation %q, got %q",
					test.expected, remediation.Type)
			}

			config := buildConfiguration(
				finding,
				remediation,
				templates[test.service],
			)

			if !strings.Contains(config, test.configMark) {
				t.Errorf("generated %s configuration is missing %q",
					test.service, test.configMark)
			}
		})
	}
}

func TestSafeWriteNewFileRejectsTraversal(t *testing.T) {
	dir := t.TempDir()

	_, err := safeWriteNewFile(dir, "../escape.conf", []byte("malicious"))
	if err == nil {
		t.Fatal("expected path traversal filename to be rejected")
	}

	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "escape.conf")); !os.IsNotExist(err) {
		t.Fatal("unexpected file created outside output directory")
	}
}

func TestSafeWriteNewFileDoesNotOverwrite(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "TLS-001-nginx.conf")
	original := []byte("original configuration")

	if err := os.WriteFile(target, original, 0644); err != nil {
		t.Fatal(err)
	}

	_, err := safeWriteNewFile(dir, filepath.Base(target), []byte("replacement"))
	if err == nil {
		t.Fatal("expected existing output file to be rejected")
	}

	content, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != string(original) {
		t.Fatal("existing configuration was overwritten")
	}
}

func TestSafeWriteRecommendationRejectsOutsidePath(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(filepath.Dir(dir), "outside-recommendations.json")

	_, err := safeWriteRecommendation(dir, outside, []byte("[]"))
	if err == nil {
		t.Fatal("expected recommendation path outside output directory to be rejected")
	}

	if _, err := os.Stat(outside); !os.IsNotExist(err) {
		t.Fatal("unexpected recommendation file created outside output directory")
	}
}

func TestSafeWriteRecommendationReplacesExistingFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "recommendations.json")

	if err := os.WriteFile(target, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}

	_, err := safeWriteRecommendation(dir, target, []byte(`{"updated":true}`))
	if err != nil {
		t.Fatalf("safe recommendation replacement failed: %v", err)
	}

	content, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != `{"updated":true}` {
		t.Fatalf("unexpected recommendation content: %s", content)
	}
}

func TestSafeWriteRecommendationRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.json")
	target := filepath.Join(dir, "recommendations.json")

	if err := os.WriteFile(outside, []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, target); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}

	_, err := safeWriteRecommendation(dir, target, []byte("overwrite"))
	if err == nil {
		t.Fatal("expected symlink target to be rejected")
	}

	content, err := os.ReadFile(outside)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "keep" {
		t.Fatal("outside symlink target was modified")
	}
}

func TestValidateFindingRejectsInjection(t *testing.T) {
	valid := Finding{
		ID:       "TLS-001",
		Service:  "nginx",
		Host:     "example.com",
		Port:     443,
		Issue:    "TLS 1.0 enabled",
		Severity: "unknown",
	}

	cases := []struct {
		name string
		edit func(*Finding)
	}{
		{"ID traversal", func(f *Finding) { f.ID = "../escape" }},
		{"ID slash", func(f *Finding) { f.ID = "TLS/001" }},
		{"host newline", func(f *Finding) { f.Host = "example.com\nlisten 80;" }},
		{"host directive", func(f *Finding) { f.Host = "example.com;listen" }},
		{"issue newline", func(f *Finding) { f.Issue = "TLS issue\nlisten 80;" }},
		{"issue too long", func(f *Finding) { f.Issue = strings.Repeat("A", 257) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			finding := valid
			tc.edit(&finding)
			if err := validateFinding(finding); err == nil {
				t.Fatal("expected unsafe finding to be rejected")
			}
		})
	}
}

func TestValidateFindingRejectsUnsupportedGoPort(t *testing.T) {
	finding := Finding{
		ID:       "TLS-PORT-001",
		Service:  "go",
		Host:     "example.com",
		Port:     8445,
		Issue:    "TLS 1.0 enabled",
		Severity: "unknown",
	}

	if err := validateFinding(finding); err == nil {
		t.Fatal("expected unsupported Go snippet port to be rejected")
	}
}

func TestCommonFindingRequiresRemediationMetadata(t *testing.T) {
	finding := Finding{
		Source:    "tls",
		Host:      "example.com",
		Algorithm: "AES",
		Severity:  "unknown",
	}

	if err := validateRemediationMetadata(finding); err == nil {
		t.Fatal("expected missing service to be rejected")
	}

	finding.Service = "nginx"

	if err := validateRemediationMetadata(finding); err == nil {
		t.Fatal("expected missing issue to be rejected")
	}

	finding.Issue = "TLS 1.0 enabled"

	if err := validateRemediationMetadata(finding); err != nil {
		t.Fatalf("complete remediation metadata rejected: %v", err)
	}
}

func TestBuildConfigurationUsesFindingPort(t *testing.T) {
	tests := []struct {
		name     string
		service  string
		template string
		want     string
	}{
		{
			name:     "nginx",
			service:  "nginx",
			template: "server {\n    listen 443 ssl;\n    server_name {{SERVER_NAME}};\n}",
			want:     "listen 8445 ssl;",
		},
		{
			name:     "apache",
			service:  "apache",
			template: "<VirtualHost *:443>\n    ServerName {{SERVER_NAME}}\n</VirtualHost>",
			want:     "<VirtualHost *:8445>",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			finding := Finding{
				ID:      "TLS-001",
				Service: tt.service,
				Host:    "example.com",
				Port:    8445,
			}

			result := buildConfiguration(
				finding,
				Remediation{Type: "legacy_protocol", Action: "Restrict TLS versions"},
				tt.template,
			)

			if !strings.Contains(result, tt.want) {
				t.Fatalf("expected configuration to contain %q, got:\n%s", tt.want, result)
			}
			if strings.Contains(result, "443") {
				t.Fatalf("unexpected old listener port in configuration:\n%s", result)
			}
			if !strings.Contains(result, "example.com") {
				t.Fatalf("expected server name substitution, got:\n%s", result)
			}
		})
	}
}

// Publishing security regression tests.
// These tests fail during local validation, before any GitHub API request.

func TestPublishFilesRejectsOutsideOutputDirectory(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	file := filepath.Join(outside, "secret.json")

	if err := os.WriteFile(file, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}

	client := &GitHubClient{}
	err := client.PublishFiles(
		"owner", "repo", "main", "test-branch",
		[]string{file}, root, "remediation-output/run1", "Test", "Test",
	)

	if err == nil || !strings.Contains(err.Error(), "outside output directory") {
		t.Fatalf("expected outside-directory rejection, got: %v", err)
	}
}

func TestPublishFilesRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target.json")
	link := filepath.Join(root, "link.json")

	if err := os.WriteFile(target, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	client := &GitHubClient{}
	err := client.PublishFiles(
		"owner", "repo", "main", "test-branch",
		[]string{link}, root, "remediation-output/run1", "Test", "Test",
	)

	if err == nil || !strings.Contains(err.Error(), "non-regular file") {
		t.Fatalf("expected symlink rejection, got: %v", err)
	}
}

func TestPublishFilesRejectsDuplicateDestinationFilenames(t *testing.T) {
	root := t.TempDir()
	dir1 := filepath.Join(root, "one")
	dir2 := filepath.Join(root, "two")

	if err := os.MkdirAll(dir1, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir2, 0700); err != nil {
		t.Fatal(err)
	}

	file1 := filepath.Join(dir1, "config.json")
	file2 := filepath.Join(dir2, "config.json")

	for _, file := range []string{file1, file2} {
		if err := os.WriteFile(file, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	client := &GitHubClient{}
	err := client.PublishFiles(
		"owner", "repo", "main", "test-branch",
		[]string{file1, file2}, root,
		"remediation-output/run1", "Test", "Test",
	)

	if err == nil || !strings.Contains(err.Error(), "duplicate repository destination") {
		t.Fatalf("expected duplicate destination rejection, got: %v", err)
	}
}

func TestPublishFilesRejectsDestinationTraversal(t *testing.T) {
	client := &GitHubClient{}
	err := client.PublishFiles(
		"owner", "repo", "main", "test-branch",
		[]string{"anything"}, t.TempDir(),
		"../outside", "Test", "Test",
	)

	if err == nil || !strings.Contains(err.Error(), "invalid repository destination") {
		t.Fatalf("expected destination traversal rejection, got: %v", err)
	}
}

type githubTestRoundTripper struct {
	target *url.URL
}

func (rt githubTestRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = rt.target.Scheme
	clone.URL.Host = rt.target.Host
	clone.Host = rt.target.Host
	return http.DefaultTransport.RoundTrip(clone)
}

func TestPublishFilesCompletesMockGitHubPRWorkflow(t *testing.T) {
	expected := []string{
		"GET /repos/test-owner/test-repo/git/ref/heads/main",
		"POST /repos/test-owner/test-repo/git/refs",
		"GET /repos/test-owner/test-repo/git/commits/base-sha",
		"POST /repos/test-owner/test-repo/git/blobs",
		"POST /repos/test-owner/test-repo/git/trees",
		"POST /repos/test-owner/test-repo/git/commits",
		"PATCH /repos/test-owner/test-repo/git/refs/heads/demo-branch",
		"POST /repos/test-owner/test-repo/pulls",
	}

	var requests []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path)

		switch r.Method + " " + r.URL.Path {
		case "GET /repos/test-owner/test-repo/git/ref/heads/main":
			w.Write([]byte(`{"object":{"sha":"base-sha"}}`))

		case "POST /repos/test-owner/test-repo/git/refs":
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"ref":"refs/heads/demo-branch"}`))

		case "GET /repos/test-owner/test-repo/git/commits/base-sha":
			w.Write([]byte(`{"tree":{"sha":"base-tree"}}`))

		case "POST /repos/test-owner/test-repo/git/blobs":
			w.Write([]byte(`{"sha":"blob-sha"}`))

		case "POST /repos/test-owner/test-repo/git/trees":
			w.Write([]byte(`{"sha":"tree-sha"}`))

		case "POST /repos/test-owner/test-repo/git/commits":
			w.Write([]byte(`{"sha":"commit-sha"}`))

		case "PATCH /repos/test-owner/test-repo/git/refs/heads/demo-branch":
			w.Write([]byte(`{"ref":"refs/heads/demo-branch"}`))

		case "POST /repos/test-owner/test-repo/pulls":
			w.Write([]byte(`{"number":42,"html_url":"https://example.test/pull/42"}`))

		default:
			http.Error(w, "unexpected request", http.StatusNotFound)
		}
	}))
	defer server.Close()

	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	file := filepath.Join(root, "recommendations.json")

	if err := os.WriteFile(file, []byte(`{"recommendations":[]}`), 0600); err != nil {
		t.Fatal(err)
	}

	client := &GitHubClient{
		token: "mock-test-token",
		httpClient: &http.Client{
			Transport: githubTestRoundTripper{target: target},
		},
	}

	err = client.PublishFiles(
		"test-owner",
		"test-repo",
		"main",
		"demo-branch",
		[]string{file},
		root,
		"remediation-output/run1",
		"Test remediation PR",
		"Automated integration test",
	)
	if err != nil {
		t.Fatalf("PublishFiles failed: %v", err)
	}

	if len(requests) != len(expected) {
		t.Fatalf("expected %d API requests, got %d: %v", len(expected), len(requests), requests)
	}

	for i := range expected {
		if requests[i] != expected[i] {
			t.Errorf("request %d: expected %q, got %q", i+1, expected[i], requests[i])
		}
	}
}

func TestNormalizeBinaryFindingsPreservesMetadata(t *testing.T) {
	report := FindingReport{
		Findings: []Finding{
			{
				SourceType:       "binary",
				FilePath:         "weak_service.elf",
				Offset:           "0x1234",
				MatchedSignature: "MD5_INIT",
				Algorithm:        "MD5",
				Severity:         "warning",
				Confidence:       "high",
				Scanner:          "binary-scanner",
				Evidence:         "Matched MD5 initialization constant",
			},
			{
				SourceType:       "container_layer",
				FilePath:         "image/layer.tar",
				LayerID:          "layer_a",
				MatchedSignature: "DES_TABLE",
				Algorithm:        "DES",
				Severity:         "high",
				Confidence:       "high",
				Scanner:          "binary-scanner",
			},
		},
	}

	normalizeFindings(&report)

	binary := report.Findings[0]
	if binary.Source != "binary" || binary.ID != "BIN-001" {
		t.Fatalf("unexpected binary normalization: %+v", binary)
	}
	if binary.File == nil || *binary.File != "weak_service.elf" {
		t.Fatalf("binary file path was not preserved: %+v", binary)
	}
	if binary.Host != "" || binary.Service != "" || binary.Port != 0 {
		t.Fatalf("normalization invented service metadata: %+v", binary)
	}

	container := report.Findings[1]
	if container.Source != "container_layer" || container.ID != "BIN-002" {
		t.Fatalf("unexpected container normalization: %+v", container)
	}
	if container.LayerID != "layer_a" {
		t.Fatalf("container layer ID was not preserved: %+v", container)
	}
}

func TestBinaryRecommendationRequiresManualReview(t *testing.T) {
	finding := Finding{
		ID:               "BIN-001",
		Source:           "binary",
		FilePath:         "weak_service.elf",
		Offset:           "0x1234",
		MatchedSignature: "MD5_INIT",
		Algorithm:        "MD5",
		Severity:         "warning",
		Confidence:       "high",
		Scanner:          "binary-scanner",
		Evidence:         "Matched MD5 initialization constant",
	}

	recommendation := binaryRecommendation(finding)

	if recommendation.Status != "review_required" {
		t.Fatalf("expected review_required, got %q", recommendation.Status)
	}
	if recommendation.FindingID != finding.ID {
		t.Fatalf("finding ID not preserved: %+v", recommendation)
	}
	if recommendation.Source != finding.Source ||
		recommendation.FilePath != finding.FilePath ||
		recommendation.Offset != finding.Offset ||
		recommendation.MatchedSignature != finding.MatchedSignature ||
		recommendation.Scanner != finding.Scanner {
		t.Fatalf("scanner metadata not preserved: %+v", recommendation)
	}
	if recommendation.Severity != "warning" {
		t.Fatalf("warning severity was changed: %q", recommendation.Severity)
	}
	if recommendation.Host != "" || recommendation.Service != "" ||
		recommendation.Port != 0 || recommendation.ConfigFile != "" {
		t.Fatalf("binary recommendation invented remediation metadata: %+v", recommendation)
	}
	if recommendation.Action == "" || recommendation.Reason == "" {
		t.Fatalf("missing review guidance: %+v", recommendation)
	}
}

func TestLoadServiceMap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service-map.json")

	data := []byte(`{"192.0.2.10:9443":"nginx"}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	mappings, err := loadServiceMap(path)
	if err != nil {
		t.Fatalf("loadServiceMap returned error: %v", err)
	}

	if mappings["192.0.2.10:9443"] != "nginx" {
		t.Fatalf("expected nginx mapping, got %q", mappings["192.0.2.10:9443"])
	}
}

func TestLoadServiceMapRejectsInvalidEntries(t *testing.T) {
	tests := []struct {
		name string
		data string
	}{
		{
			name: "invalid endpoint",
			data: `{"invalid-endpoint":"nginx"}`,
		},
		{
			name: "invalid port",
			data: `{"192.0.2.10:70000":"nginx"}`,
		},
		{
			name: "unsupported service",
			data: `{"192.0.2.10:9443":"unknown-service"}`,
		},
		{
			name: "invalid JSON",
			data: `{"192.0.2.10:9443":`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "service-map.json")

			if err := os.WriteFile(path, []byte(tt.data), 0600); err != nil {
				t.Fatal(err)
			}

			if _, err := loadServiceMap(path); err == nil {
				t.Fatal("expected invalid service map to be rejected")
			}
		})
	}
}

func TestApplyServiceMap(t *testing.T) {
	report := FindingReport{
		Findings: []Finding{
			{
				ID:     "TLS-MAP-001",
				Source: "tls",
				Host:   "192.0.2.10",
				Port:   9443,
				Issue:  "TLS 1.0 enabled",
			},
			{
				ID:     "TLS-MAP-002",
				Source: "tls",
				Host:   "192.0.2.11",
				Port:   9443,
				Issue:  "TLS 1.0 enabled",
			},
		},
	}

	mappings := map[string]string{
		"192.0.2.10:9443": "nginx",
	}

	if err := applyServiceMap(&report, mappings); err != nil {
		t.Fatalf("applyServiceMap returned error: %v", err)
	}

	if report.Findings[0].Service != "nginx" {
		t.Fatalf("expected mapped service nginx, got %q", report.Findings[0].Service)
	}

	if report.Findings[1].Service != "" {
		t.Fatalf("unmapped finding should remain without service, got %q", report.Findings[1].Service)
	}
}

func TestApplyServiceMapRejectsServiceConflict(t *testing.T) {
	report := FindingReport{
		Findings: []Finding{
			{
				ID:      "TLS-MAP-003",
				Source:  "tls",
				Host:    "192.0.2.10",
				Port:    9443,
				Service: "apache",
			},
		},
	}

	mappings := map[string]string{
		"192.0.2.10:9443": "nginx",
	}

	if err := applyServiceMap(&report, mappings); err == nil {
		t.Fatal("expected conflicting service mapping to be rejected")
	}
}

func TestApplyServiceMapPreservesExplicitService(t *testing.T) {
	report := FindingReport{
		Findings: []Finding{
			{
				ID:      "TLS-MAP-004",
				Host:    "192.0.2.10",
				Port:    9443,
				Service: "nginx",
			},
		},
	}

	mappings := map[string]string{
		"192.0.2.10:9443": "nginx",
	}

	if err := applyServiceMap(&report, mappings); err != nil {
		t.Fatalf("matching explicit service was rejected: %v", err)
	}

	if report.Findings[0].Service != "nginx" {
		t.Fatalf("explicit service was unexpectedly changed: %q", report.Findings[0].Service)
	}
}

func TestPublishingBlockReason(t *testing.T) {
	tests := []struct {
		name           string
		successful     int
		reviewRequired int
		want           string
	}{
		{
			name:       "valid and skipped findings allow publishing",
			successful: 1,
		},
		{
			name: "no generated configurations blocks publishing",
			want: "no configurations generated",
		},
		{
			name:           "review required blocks publishing",
			successful:     1,
			reviewRequired: 1,
			want:           "review-required findings need manual review",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := publishingBlockReason(tt.successful, tt.reviewRequired)
			if got != tt.want {
				t.Fatalf("publishingBlockReason() = %q, want %q", got, tt.want)
			}
		})
	}
}
