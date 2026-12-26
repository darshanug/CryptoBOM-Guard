package main

import (
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

//go:embed templates/nginx.conf
var nginxTemplate string

//go:embed templates/apache.conf
var apacheTemplate string

//go:embed templates/go_tls.go
var goTemplate string

//go:embed templates/java_tls.java
var javaTemplate string

type Finding struct {
	ID        string   `json:"id"`
	Source    string   `json:"source"`
	File      *string  `json:"file"`
	Host      string   `json:"host"`
	Line      *int     `json:"line"`
	Port      int      `json:"port"`
	Issue     string   `json:"issue"`
	Severity  string   `json:"severity"`
	Algorithm string   `json:"algorithm"`
	Library   *string  `json:"library"`
	KeySize   *int     `json:"key_size"`
	Service   string   `json:"service"`
	Evidence  string   `json:"evidence"`
	RiskScore *float64 `json:"risk_score"`
}

type FindingReport struct {
	Findings []Finding `json:"findings"`
}

func normalizeFindings(report *FindingReport) {
	for i := range report.Findings {
		finding := &report.Findings[i]

		finding.Source = strings.ToLower(strings.TrimSpace(finding.Source))
		finding.Service = strings.ToLower(strings.TrimSpace(finding.Service))
		finding.Issue = strings.TrimSpace(finding.Issue)
		finding.Algorithm = strings.TrimSpace(finding.Algorithm)
		finding.Severity = strings.ToLower(strings.TrimSpace(finding.Severity))
		finding.Evidence = strings.TrimSpace(finding.Evidence)

		// Preserve existing IDs. Do not invent vulnerability IDs
		// for common findings.
		if finding.ID == "" && finding.Source != "" {
			finding.ID = fmt.Sprintf("COMMON-%03d", i+1)
		}

		// Extract the port from a TLS host such as example.com:443.
		// This is metadata extraction, not service identification.
		if finding.Port == 0 && finding.Source == "tls" && finding.Host != "" {
			if host, port, err := strings.Cut(finding.Host, ":"); err && host != "" {
				if parsedPort, parseErr := strconv.Atoi(port); parseErr == nil &&
					parsedPort >= 1 && parsedPort <= 65535 {
					finding.Host = host
					finding.Port = parsedPort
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
	if strings.TrimSpace(f.ID) == "" {
		return fmt.Errorf("missing finding ID")
	}
	if strings.TrimSpace(f.Issue) == "" {
		return fmt.Errorf("missing issue description")
	}
	if strings.TrimSpace(f.Host) == "" {
		return fmt.Errorf("missing host")
	}
	if strings.ContainsAny(f.Host, " \t\r\n;{}") {
		return fmt.Errorf("invalid host format")
	}
	if f.Port < 1 || f.Port > 65535 {
		return fmt.Errorf("invalid port: %d", f.Port)
	}

	switch strings.ToLower(strings.TrimSpace(f.Severity)) {
	case "critical", "high", "medium", "low", "info":
	default:
		return fmt.Errorf("invalid severity: %s", f.Severity)
	}

	if _, err := getTemplate(f.Service); err != nil {
		return err
	}

	return nil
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

func main() {
	input := flag.String("input", "sample-findings.json", "Input findings JSON file")
	dryRun := flag.Bool("dry-run", true, "Preview remediation without writing files")
	outputDir := flag.String("output-dir", "generated", "Output directory")
	githubCheck := flag.Bool("github-check", false, "Check GitHub API connectivity")
	githubOwner := flag.String("github-owner", "darshanug", "GitHub repository owner")
	githubRepo := flag.String("github-repo", "CryptoBOM-Guard", "GitHub repository name")
	branchCheck := flag.Bool("github-branch-check", false, "Read a GitHub branch commit SHA")
	baseBranch := flag.String("github-base-branch", "main", "Base branch to inspect")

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

	if len(report.Findings) == 0 {
		fmt.Println("No findings to remediate.")
		return
	}

	successful := 0
	skipped := 0

	for _, finding := range report.Findings {
		fmt.Printf("\nFinding: %s\n", finding.ID)

		if err := validateRemediationMetadata(finding); err != nil {
			fmt.Printf("SKIPPED: %v\n", err)
			skipped++
			continue
		}
		if err := validateFinding(finding); err != nil {
			fmt.Printf("SKIPPED: %v\n", err)
			skipped++
			continue
		}

		remediation, err := determineRemediation(finding)
		if err != nil {
			fmt.Printf("SKIPPED: %v\n", err)
			skipped++
			continue
		}

		config, err := getTemplate(finding.Service)
		if err != nil {
			fmt.Printf("SKIPPED: %v\n", err)
			skipped++
			continue
		}

		config = buildConfiguration(finding, remediation, config)

		service := strings.ToLower(strings.TrimSpace(finding.Service))

		fmt.Printf("Service: %s\n", service)
		fmt.Printf("Host: %s:%d\n", finding.Host, finding.Port)
		fmt.Printf("Issue: %s\n", finding.Issue)
		fmt.Printf("Severity: %s\n", finding.Severity)
		fmt.Printf("Remediation: %s\n", remediation.Action)
		fmt.Printf("Reason: %s\n", remediation.Reason)

		if *dryRun {
			fmt.Println("DRY RUN: Proposed configuration:")
			fmt.Println(config)
			successful++
			continue
		}

		if err := os.MkdirAll(*outputDir, 0755); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to create output directory: %v\n", err)
			os.Exit(1)
		}

		extension := ".conf"
		if service == "go" {
			extension = ".go"
		} else if service == "java" {
			extension = ".java"
		}

		filename := fmt.Sprintf("%s-%s%s", finding.ID, service, extension)
		path := filepath.Join(*outputDir, filename)

		if err := os.WriteFile(path, []byte(config), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to write %s: %v\n", path, err)
			skipped++
			continue
		}

		fmt.Printf("Generated remediation file: %s\n", path)
		successful++
	}

	fmt.Println("\n===== SUMMARY =====")
	fmt.Printf("Processed: %d\n", len(report.Findings))
	fmt.Printf("Successful: %d\n", successful)
	fmt.Printf("Skipped: %d\n", skipped)

	if *githubPublish {
		if skipped > 0 || successful == 0 {
			fmt.Fprintln(os.Stderr, "Publishing stopped: findings were skipped or no configurations were generated.")
			os.Exit(1)
		}

		branch := *githubBranch
		if branch == "" {
			branch = "remediation/" + time.Now().UTC().Format("20060102-150405")
		}

		client, err := newGitHubClient()
		if err != nil {
			fmt.Fprintf(os.Stderr, "GitHub setup failed: %v\n", err)
			os.Exit(1)
		}

		fmt.Println("\n===== GITHUB PUBLISHING =====")
		err = client.PublishDirectory(
			*githubOwner,
			*githubRepo,
			*baseBranch,
			branch,
			*outputDir,
			*prTitle,
			"Automated remediation configurations generated from security findings. Please review before merging.",
		)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Publishing failed: %v\n", err)
			os.Exit(1)
		}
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
