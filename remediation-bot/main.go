package main

import (
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var findingIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var hostnameLabelPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

//go:embed templates/nginx.conf
var nginxTemplate string

//go:embed templates/apache.conf
var apacheTemplate string

//go:embed templates/go_tls.go
var goTemplate string

//go:embed templates/java_tls.java
var javaTemplate string

type Finding struct {
	ReportedHost     string   `json:"-"`
	ID               string   `json:"id"`
	Source           string   `json:"source"`
	SourceType       string   `json:"source_type"`
	File             *string  `json:"file"`
	FilePath         string   `json:"file_path"`
	Host             string   `json:"host"`
	Line             *int     `json:"line"`
	Port             int      `json:"port"`
	Issue            string   `json:"issue"`
	Severity         string   `json:"severity"`
	Algorithm        string   `json:"algorithm"`
	Library          *string  `json:"library"`
	KeySize          *int     `json:"key_size"`
	Service          string   `json:"service"`
	Evidence         string   `json:"evidence"`
	RiskScore        *float64 `json:"risk_score"`
	Offset           string   `json:"offset"`
	LayerID          string   `json:"layer_id"`
	MatchedSignature string   `json:"matched_signature"`
	Confidence       string   `json:"confidence"`
	Scanner          string   `json:"scanner"`
}

type FindingReport struct {
	Findings []Finding `json:"findings"`
}

func normalizeFindings(report *FindingReport) {
	for i := range report.Findings {
		finding := &report.Findings[i]

		finding.Source = strings.ToLower(strings.TrimSpace(finding.Source))
		finding.SourceType = strings.ToLower(strings.TrimSpace(finding.SourceType))

		// Accept the binary scanner's source_type field without
		// inventing service, host, port, or vulnerability metadata.
		if finding.Source == "" {
			finding.Source = finding.SourceType
		}

		if finding.File == nil && finding.FilePath != "" {
			filePath := finding.FilePath
			finding.File = &filePath
		}

		finding.Service = strings.ToLower(strings.TrimSpace(finding.Service))
		finding.Issue = strings.TrimSpace(finding.Issue)
		finding.Algorithm = strings.TrimSpace(finding.Algorithm)
		finding.Severity = strings.ToLower(strings.TrimSpace(finding.Severity))
		finding.Evidence = strings.TrimSpace(finding.Evidence)

		// Preserve existing IDs. Do not invent vulnerability IDs
		// for common findings.
		if finding.ID == "" && (finding.Source == "binary" || finding.Source == "container_layer") {
			finding.ID = fmt.Sprintf("BIN-%03d", i+1)
		} else if finding.ID == "" && finding.Source != "" {
			finding.ID = fmt.Sprintf("COMMON-%03d", i+1)
		}

		finding.ReportedHost = finding.Host

		// Extract or strip the port from a TLS host such as example.com:443 or 127.0.0.1:8444.
		// This is metadata extraction, not service identification.
		if finding.Source == "tls" && finding.Host != "" {
			if host, port, err := net.SplitHostPort(finding.Host); err == nil {
				if parsedPort, parseErr := strconv.Atoi(port); parseErr == nil &&
					parsedPort >= 1 && parsedPort <= 65535 {
					if finding.Port == 0 {
						finding.Host = strings.Trim(host, "[]")
						finding.Port = parsedPort
					} else if finding.Port == parsedPort {
						finding.Host = strings.Trim(host, "[]")
					}
				}
			}
		}
	}
}

type Remediation struct {
	Type   string
	Action string
	Reason string
}

func getTemplate(service string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case "nginx":
		return nginxTemplate, nil
	case "apache":
		return apacheTemplate, nil
	case "go":
		return goTemplate, nil
	case "java":
		return javaTemplate, nil
	default:
		return "", fmt.Errorf("unsupported service: %s", service)
	}
}

func validateRemediationMetadata(f Finding) error {
	if f.Source == "" {
		return nil
	}

	if strings.TrimSpace(f.Service) == "" {
		return fmt.Errorf("common finding has no target service; cannot select a configuration template")
	}

	if strings.TrimSpace(f.Issue) == "" {
		return fmt.Errorf("common finding has no actionable vulnerability description")
	}

	return nil
}

func validateFinding(f Finding) error {
	if !findingIDPattern.MatchString(f.ID) || strings.Contains(f.ID, "..") {
		return fmt.Errorf("invalid finding ID: use 1-64 letters, digits, dot, underscore or hyphen; '..' is not allowed")
	}
	if strings.TrimSpace(f.Issue) == "" {
		return fmt.Errorf("missing issue description")
	}
	if strings.TrimSpace(f.Host) == "" {
		return fmt.Errorf("missing host")
	}
	if !validFindingHost(f.Host) {
		return fmt.Errorf("invalid host format")
	}
	if len(f.Issue) > 256 || strings.IndexFunc(f.Issue, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}) >= 0 {
		return fmt.Errorf("invalid issue description: control characters and descriptions over 256 bytes are not allowed")
	}
	if f.Port < 1 || f.Port > 65535 {
		return fmt.Errorf("invalid port: %d", f.Port)
	}

	switch strings.ToLower(strings.TrimSpace(f.Severity)) {
	case "critical", "high", "medium", "low", "info", "unknown":
	default:
		return fmt.Errorf("invalid severity: %s", f.Severity)
	}

	service := strings.ToLower(strings.TrimSpace(f.Service))
	if _, err := getTemplate(service); err != nil {
		return err
	}
	if (service == "go" || service == "java") && f.Port != 443 {
		return fmt.Errorf("unsupported port %d for %s TLS snippet: listener ports are not configured by this template (supported port: 443)", f.Port, service)
	}

	return nil
}

func validFindingHost(host string) bool {
	if host != strings.TrimSpace(host) || host == "" ||
		strings.ContainsAny(host, " /\\;{}#'\"\t\r\n") {
		return false
	}
	if net.ParseIP(strings.Trim(host, "[]")) != nil {
		return true
	}
	if len(host) > 253 {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !hostnameLabelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func determineRemediation(f Finding) (Remediation, error) {
	details := strings.ToLower(f.Issue + " " + f.Algorithm)

	switch {
	case strings.Contains(details, "tls 1.0"),
		strings.Contains(details, "tls 1.1"),
		strings.Contains(details, "tlsv1.0"),
		strings.Contains(details, "tlsv1.1"):

		return Remediation{
			Type:   "legacy_protocol",
			Action: "Disable legacy TLS protocols",
			Reason: "Allow TLS 1.2 and TLS 1.3 only.",
		}, nil

	case strings.Contains(details, "weak cipher"),
		strings.Contains(details, "rc4"),
		strings.Contains(details, "3des"),
		strings.Contains(details, "des-cbc"),
		strings.Contains(details, "null cipher"),
		strings.Contains(details, "export cipher"):

		return Remediation{
			Type:   "weak_cipher",
			Action: "Disable weak cipher suites",
			Reason: "Use approved modern cipher suites.",
		}, nil

	default:
		return Remediation{}, fmt.Errorf(
			"no remediation rule available for this vulnerability",
		)
	}
}

type Recommendation struct {
	FindingID        string   `json:"finding_id"`
	Source           string   `json:"source"`
	FilePath         string   `json:"file_path,omitempty"`
	Offset           string   `json:"offset,omitempty"`
	LayerID          string   `json:"layer_id,omitempty"`
	MatchedSignature string   `json:"matched_signature,omitempty"`
	Confidence       string   `json:"confidence,omitempty"`
	Scanner          string   `json:"scanner,omitempty"`
	Evidence         string   `json:"evidence,omitempty"`
	Algorithm        string   `json:"algorithm,omitempty"`
	Service          string   `json:"service"`
	Host             string   `json:"host"`
	Port             int      `json:"port"`
	Issue            string   `json:"issue"`
	Severity         string   `json:"severity"`
	RiskScore        *float64 `json:"risk_score,omitempty"`
	RemediationType  string   `json:"remediation_type,omitempty"`
	Action           string   `json:"action,omitempty"`
	Reason           string   `json:"reason,omitempty"`
	ConfigFile       string   `json:"config_file,omitempty"`
	Status           string   `json:"status"`
	SkipReason       string   `json:"skip_reason,omitempty"`
}

func binaryRecommendation(f Finding) Recommendation {
	signature := strings.ToUpper(strings.TrimSpace(f.MatchedSignature))
	algorithm := strings.ToUpper(strings.TrimSpace(f.Algorithm))

	action := "Review cryptographic usage manually"
	reason := "A binary signature match establishes presence, not active use or exploitability. Verify call sites and runtime behavior before changing cryptographic configuration."

	switch {
	case strings.Contains(signature, "AES_SBOX"):
		action = "Record AES implementation presence; no automatic change"
		reason = "An AES substitution-table constant alone does not establish weak AES configuration or insecure key usage."

	case strings.Contains(signature, "MD5") || algorithm == "MD5":
		action = "Review MD5 usage and replace security-sensitive digest operations"
		reason = "MD5 is unsuitable for security-sensitive collision-resistant hashing. Confirm the import is used and identify its purpose before changing it."

	case strings.Contains(signature, "SHA1") || algorithm == "SHA-1":
		action = "Review SHA-1 usage and migrate security-sensitive digest operations"
		reason = "SHA-1 is deprecated for collision-resistant security uses. Confirm actual call sites and protocol context before changing it."

	case strings.Contains(signature, "DES") || algorithm == "DES":
		action = "Review DES usage and migrate to an approved modern cipher"
		reason = "DES has an inadequate key size for modern security. Confirm actual use and compatibility requirements before migration."

	case strings.Contains(signature, "RSA") || algorithm == "RSA":
		action = "Review RSA key size, padding, and cryptographic usage"
		reason = "An RSA OID or key-generation import does not establish an insecure key size or padding mode. Inspect actual parameters and call sites."
	}

	issue := strings.TrimSpace(f.Issue)
	if issue == "" {
		issue = "Binary signature detected: " + signature
		if signature == "" {
			issue = "Binary algorithm signature detected: " + algorithm
		}
	}

	filePath := f.FilePath
	if filePath == "" && f.File != nil {
		filePath = *f.File
	}

	return Recommendation{
		FindingID:        f.ID,
		Source:           f.Source,
		FilePath:         filePath,
		Offset:           f.Offset,
		LayerID:          f.LayerID,
		MatchedSignature: f.MatchedSignature,
		Confidence:       f.Confidence,
		Scanner:          f.Scanner,
		Evidence:         f.Evidence,
		Algorithm:        f.Algorithm,
		Issue:            issue,
		Severity:         f.Severity,
		Action:           action,
		Reason:           reason,
		Status:           "review_required",
	}
}

func skippedRecommendation(f Finding, reason string) Recommendation {
	return Recommendation{
		FindingID:  f.ID,
		Source:     f.Source,
		Service:    f.Service,
		Host:       reportedHost(f),
		Port:       f.Port,
		Issue:      f.Issue,
		Severity:   f.Severity,
		RiskScore:  f.RiskScore,
		Status:     "skipped",
		SkipReason: reason,
	}
}

func buildConfiguration(f Finding, remediation Remediation, config string) string {
	service := strings.ToLower(strings.TrimSpace(f.Service))

	switch remediation.Type {

	case "legacy_protocol":
		// All four baseline templates already restrict protocols
		// to TLS 1.2 and TLS 1.3.

	case "weak_cipher":
		switch service {

		case "nginx":
			config = strings.ReplaceAll(
				config,
				"ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;",
				"ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;",
			)

		case "apache":
			config = strings.ReplaceAll(
				config,
				"SSLCipherSuite HIGH:!aNULL:!MD5:!3DES",
				"SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5:!DSS:!3DES:!RC4",
			)

		case "go":
			config = strings.Replace(
				config,
				"CurvePreferences: []tls.CurveID{",
				`CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},
		CurvePreferences: []tls.CurveID{`,
				1,
			)

		case "java":
			config = strings.Replace(
				config,
				"// Apply the updated TLS parameters.",
				`// Restrict TLS 1.2 cipher suites to approved strong suites.
        parameters.setCipherSuites(new String[]{
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        });

        // Apply the updated TLS parameters.`,
				1,
			)
		}
	}

	// Apply the validated finding port to templates with configurable listeners.
	if f.Port > 0 {
		switch service {
		case "nginx":
			config = strings.Replace(
				config,
				"listen 443 ssl;",
				fmt.Sprintf("listen %d ssl;", f.Port),
				1,
			)
		case "apache":
			config = strings.Replace(
				config,
				"<VirtualHost *:443>",
				fmt.Sprintf("<VirtualHost *:%d>", f.Port),
				1,
			)
		}
	}

	config = strings.ReplaceAll(config, "{{SERVER_NAME}}", f.Host)

	commentPrefix := "#"
	if service == "go" || service == "java" {
		commentPrefix = "//"
	}

	header := fmt.Sprintf(
		"%s Finding: %s\n%s Detected issue: %s\n%s Remediation: %s\n\n",
		commentPrefix,
		f.ID,
		commentPrefix,
		f.Issue,
		commentPrefix,
		remediation.Action,
	)

	return header + config
}

func safeWriteNewFile(root, filename string, data []byte) (string, error) {
	if filename == "" || filepath.Base(filename) != filename {
		return "", fmt.Errorf("invalid output filename")
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(absRoot, 0755); err != nil {
		return "", err
	}
	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", err
	}

	target := filepath.Join(resolvedRoot, filename)
	rel, err := filepath.Rel(resolvedRoot, target)
	if err != nil || rel == ".." || filepath.IsAbs(rel) ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("output path escapes output directory")
	}

	file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return "", fmt.Errorf("cannot create output file without overwriting: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		os.Remove(target)
		return "", err
	}
	if err := file.Close(); err != nil {
		os.Remove(target)
		return "", err
	}
	return target, nil
}

func safeWriteRecommendation(root, filename string, data []byte) (string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	absTarget, err := filepath.Abs(filename)
	if err != nil {
		return "", err
	}

	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil || rel == ".." || filepath.IsAbs(rel) ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("recommendations path must remain inside output directory")
	}

	if err := os.MkdirAll(filepath.Dir(absTarget), 0755); err != nil {
		return "", err
	}

	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", err
	}
	resolvedParent, err := filepath.EvalSymlinks(filepath.Dir(absTarget))
	if err != nil {
		return "", err
	}
	resolvedRel, err := filepath.Rel(resolvedRoot, resolvedParent)
	if err != nil || resolvedRel == ".." || filepath.IsAbs(resolvedRel) ||
		strings.HasPrefix(resolvedRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("recommendations parent directory escapes output directory")
	}

	if info, err := os.Lstat(absTarget); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", fmt.Errorf("recommendations target must be a regular file")
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}

	temp, err := os.CreateTemp(resolvedParent, ".recommendations-*.tmp")
	if err != nil {
		return "", err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)

	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return "", err
	}
	if err := temp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tempName, filepath.Join(resolvedParent, filepath.Base(absTarget))); err != nil {
		return "", err
	}
	return filepath.Join(resolvedParent, filepath.Base(absTarget)), nil
}

func loadServiceMap(path string) (map[string]string, error) {
	mappings := make(map[string]string)

	if strings.TrimSpace(path) == "" {
		return mappings, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read service map: %w", err)
	}

	var raw map[string]string
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("invalid service-map JSON: %w", err)
	}

	for endpoint, service := range raw {
		host, portText, err := net.SplitHostPort(endpoint)
		if err != nil || !validFindingHost(host) {
			return nil, fmt.Errorf("invalid service-map endpoint: %q", endpoint)
		}

		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid port in service-map endpoint: %q", endpoint)
		}

		service = strings.ToLower(strings.TrimSpace(service))
		if _, err := getTemplate(service); err != nil {
			return nil, fmt.Errorf("invalid service for %q: %w", endpoint, err)
		}

		normalizedEndpoint := net.JoinHostPort(host, strconv.Itoa(port))
		if _, exists := mappings[normalizedEndpoint]; exists {
			return nil, fmt.Errorf("duplicate normalized service-map endpoint: %q", normalizedEndpoint)
		}

		mappings[normalizedEndpoint] = service
	}

	return mappings, nil
}

func applyServiceMap(report *FindingReport, mappings map[string]string) error {
	for i := range report.Findings {
		finding := &report.Findings[i]

		if finding.Host == "" || finding.Port < 1 || finding.Port > 65535 {
			continue
		}

		endpoint := net.JoinHostPort(finding.Host, strconv.Itoa(finding.Port))
		mappedService, exists := mappings[endpoint]
		if !exists {
			continue
		}

		if finding.Service != "" && finding.Service != mappedService {
			return fmt.Errorf(
				"service-map conflict for %s: finding says %q, mapping says %q",
				endpoint,
				finding.Service,
				mappedService,
			)
		}

		if finding.Service == "" {
			finding.Service = mappedService
		}
	}

	return nil
}

func main() {
	input := flag.String("input", "sample-findings.json", "Input findings JSON file")
	serviceMapPath := flag.String(
		"service-map",
		"",
		"Optional JSON mapping of verified host:port endpoints to services",
	)
	dryRun := flag.Bool("dry-run", true, "Preview remediation without writing files")
	outputDir := flag.String("output-dir", "generated", "Output directory")
	githubCheck := flag.Bool("github-check", false, "Check GitHub API connectivity")
	githubOwner := flag.String("github-owner", "darshanug", "GitHub repository owner")
	githubRepo := flag.String("github-repo", "CryptoBOM-Guard", "GitHub repository name")
	branchCheck := flag.Bool("github-branch-check", false, "Read a GitHub branch commit SHA")
	baseBranch := flag.String("github-base-branch", "main", "Base branch to inspect")
	recommendationsOutput := flag.String(
		"recommendations-output",
		"",
		"JSON output file for structured remediation recommendations",
	)

	githubPublish := flag.Bool("github-publish", false, "Publish generated files and open a GitHub PR")
	githubBranch := flag.String("github-branch", "", "Remediation branch name")
	prTitle := flag.String("github-pr-title", "Automated TLS remediation", "Pull request title")
	flag.Parse()

	if *githubPublish && *dryRun {
		fmt.Fprintln(os.Stderr, "Publishing requires -dry-run=false.")
		os.Exit(1)
	}

	if *branchCheck {
		client, err := newGitHubClient()
		if err != nil {
			fmt.Fprintf(os.Stderr, "GitHub setup failed: %v\n", err)
			os.Exit(1)
		}

		sha, err := client.GetBranchSHA(*githubOwner, *githubRepo, *baseBranch)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Branch check failed: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("Branch: %s\n", *baseBranch)
		fmt.Printf("Latest commit SHA: %s\n", sha)
		return
	}

	if *githubCheck {
		client, err := newGitHubClient()
		if err != nil {
			fmt.Fprintf(os.Stderr, "GitHub setup failed: %v\n", err)
			os.Exit(1)
		}

		if err := client.CheckConnection(*githubOwner, *githubRepo); err != nil {
			fmt.Fprintf(os.Stderr, "GitHub check failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	data, err := os.ReadFile(*input)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to read findings: %v\n", err)
		os.Exit(1)
	}

	var report FindingReport
	if err := json.Unmarshal(data, &report); err != nil {
		fmt.Fprintf(os.Stderr, "Invalid findings JSON: %v\n", err)
		os.Exit(1)
	}

	normalizeFindings(&report)

	serviceMappings, err := loadServiceMap(*serviceMapPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Service-map error: %v\n", err)
		os.Exit(1)
	}

	if err := applyServiceMap(&report, serviceMappings); err != nil {
		fmt.Fprintf(os.Stderr, "Service-map conflict: %v\n", err)
		os.Exit(1)
	}

	if len(report.Findings) == 0 {
		fmt.Println("No findings to remediate.")
		return
	}

	successful := 0
	skipped := 0
	reviewRequired := 0
	recommendations := []Recommendation{}
	generatedFiles := []string{}

	for _, finding := range report.Findings {
		fmt.Printf("\nFinding: %s\n", finding.ID)
		if finding.Source == "binary" || finding.Source == "container_layer" {
			recommendation := binaryRecommendation(finding)
			fmt.Printf("REVIEW REQUIRED: %s\n", recommendation.Action)
			recommendations = append(recommendations, recommendation)
			reviewRequired++
			continue
		}
		if err := validateRemediationMetadata(finding); err != nil {
			fmt.Printf("SKIPPED: %v\n", err)
			skipped++
			recommendations = append(
				recommendations,
				skippedRecommendation(finding, err.Error()),
			)
			continue
		}
		if err := validateFinding(finding); err != nil {
			fmt.Printf("SKIPPED: %v\n", err)
			skipped++
			recommendations = append(
				recommendations,
				skippedRecommendation(finding, err.Error()),
			)
			continue
		}

		if finding.Severity == "info" {
			fmt.Println("INFO ONLY: no remediation generated")
			recommendations = append(recommendations, skippedRecommendation(finding, "informational finding"))
			skipped++
			continue
		}

		remediation, err := determineRemediation(finding)
		if err != nil {
			fmt.Printf("SKIPPED: %v\n", err)
			skipped++
			recommendations = append(
				recommendations,
				skippedRecommendation(finding, err.Error()),
			)
			continue
		}

		config, err := getTemplate(finding.Service)
		if err != nil {
			fmt.Printf("SKIPPED: %v\n", err)
			skipped++
			recommendations = append(
				recommendations,
				skippedRecommendation(finding, err.Error()),
			)
			continue
		}

		config = buildConfiguration(finding, remediation, config)
		service := strings.ToLower(strings.TrimSpace(finding.Service))

		extension := ".conf"
		if service == "go" {
			extension = ".go"
		} else if service == "java" {
			extension = ".java"
		}

		filename := fmt.Sprintf("%s-%s%s", finding.ID, service, extension)

		fmt.Printf("Service: %s\n", service)
		fmt.Printf("Host: %s:%d\n", finding.Host, finding.Port)
		fmt.Printf("Issue: %s\n", finding.Issue)
		fmt.Printf("Severity: %s\n", finding.Severity)
		fmt.Printf("Remediation: %s\n", remediation.Action)
		fmt.Printf("Reason: %s\n", remediation.Reason)

		if *dryRun {
			fmt.Println("DRY RUN: Proposed configuration:")
			fmt.Println(config)

			recommendations = append(recommendations, Recommendation{
				FindingID:       finding.ID,
				Source:          finding.Source,
				Service:         service,
				Host:            reportedHost(finding),
				Port:            finding.Port,
				Issue:           finding.Issue,
				Severity:        finding.Severity,
				RiskScore:       finding.RiskScore,
				RemediationType: remediation.Type,
				Action:          remediation.Action,
				Reason:          remediation.Reason,
				ConfigFile:      filename,
				Status:          "dry_run",
			})

			successful++
			continue
		}

		path, err := safeWriteNewFile(*outputDir, filename, []byte(config))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to write %s: %v\\n", filename, err)
			skipped++
			recommendations = append(
				recommendations,
				skippedRecommendation(finding, err.Error()),
			)
			continue
		}

		fmt.Printf("Generated remediation file: %s\n", path)
		generatedFiles = append(generatedFiles, path)
		recommendations = append(recommendations, Recommendation{
			FindingID:       finding.ID,
			Source:          finding.Source,
			Service:         service,
			Host:            reportedHost(finding),
			Port:            finding.Port,
			Issue:           finding.Issue,
			Severity:        finding.Severity,
			RiskScore:       finding.RiskScore,
			RemediationType: remediation.Type,
			Action:          remediation.Action,
			Reason:          remediation.Reason,
			ConfigFile:      filename,
			Status:          "generated",
		})
		successful++
	}

	recommendationData, err := json.MarshalIndent(
		recommendations, "", "  ",
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to encode recommendations: %v\n", err)
		os.Exit(1)
	}

	recommendationPath := *recommendationsOutput
	if recommendationPath == "" {
		recommendationPath = filepath.Join(*outputDir, "recommendations.json")
	}

	recommendationPath, err = safeWriteRecommendation(
		*outputDir, recommendationPath, recommendationData,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to write recommendations safely: %v\\n", err)
		os.Exit(1)
	}

	fmt.Printf("Structured recommendations: %s\\n", recommendationPath)
	generatedFiles = append(generatedFiles, recommendationPath)

	fmt.Println("\n===== SUMMARY =====")
	fmt.Printf("Processed: %d\n", len(report.Findings))
	fmt.Printf("Successful: %d\n", successful)
	fmt.Printf("Skipped: %d\n", skipped)
	fmt.Printf("Review required: %d\n", reviewRequired)

	if *githubPublish {
		if reason := publishingBlockReason(successful, reviewRequired); reason != "" {
			fmt.Fprintf(os.Stderr, "Publishing stopped: %s.\n", reason)
			os.Exit(1)
		}

		runID := time.Now().UTC().Format("20060102-150405")
		branch := *githubBranch
		if branch == "" {
			branch = "remediation/" + runID
		}
		destinationDir := "remediation-bot-output/" + runID

		client, err := newGitHubClient()
		if err != nil {
			fmt.Fprintf(os.Stderr, "GitHub setup failed: %v\n", err)
			os.Exit(1)
		}

		fmt.Println("\n===== GITHUB PUBLISHING =====")
		err = client.PublishFiles(
			*githubOwner,
			*githubRepo,
			*baseBranch,
			branch,
			generatedFiles,
			*outputDir,
			destinationDir,
			*prTitle,
			buildPRDescription(recommendations),
		)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Publishing failed: %v\n", err)
			os.Exit(1)
		}
	}
}

func publishingBlockReason(successful, reviewRequired int) string {
	if successful == 0 {
		return "no configurations generated"
	}

	if reviewRequired > 0 {
		return "review-required findings need manual review"
	}

	return ""
}
