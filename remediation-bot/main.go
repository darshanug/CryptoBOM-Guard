package main

import (
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	ID        string `json:"id"`
	Service   string `json:"service"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Issue     string `json:"issue"`
	Severity  string `json:"severity"`
	Algorithm string `json:"algorithm"`
}

type FindingReport struct {
	Findings []Finding `json:"findings"`
}

type Remediation struct {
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
		strings.Contains(details, "tls 1.1"):

		return Remediation{
			Action: "Disable legacy TLS protocols",
			Reason: "Allow TLS 1.2 and TLS 1.3 only.",
		}, nil

	case strings.Contains(details, "weak cipher"):

		return Remediation{
			Action: "Disable weak cipher suites",
			Reason: "Use approved modern cipher suites.",
		}, nil

	default:
		return Remediation{}, fmt.Errorf(
			"no remediation rule available for this vulnerability",
		)
	}
}

func main() {
	input := flag.String("input", "sample-findings.json", "Input findings JSON file")
	dryRun := flag.Bool("dry-run", true, "Preview remediation without writing files")
	outputDir := flag.String("output-dir", "generated", "Output directory")
	flag.Parse()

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

	if len(report.Findings) == 0 {
		fmt.Println("No findings to remediate.")
		return
	}

	successful := 0
	skipped := 0

	for _, finding := range report.Findings {
		fmt.Printf("\nFinding: %s\n", finding.ID)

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
		config = strings.ReplaceAll(config, "{{SERVER_NAME}}", finding.Host)

		service := strings.ToLower(strings.TrimSpace(finding.Service))

		fmt.Printf("Service: %s\n", service)
		fmt.Printf("Host: %s:%d\n", finding.Host, finding.Port)
		fmt.Printf("Issue: %s\n", finding.Issue)
		fmt.Printf("Severity: %s\n", finding.Severity)
		fmt.Printf("Remediation: %s\n", remediation.Action)
		fmt.Printf("Reason: %s\n", remediation.Reason)

		if *dryRun {
			fmt.Println("DRY RUN: Proposed configuration template:")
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
}
func buildConfiguration(f Finding, remediation Remediation, config string) string {
	config = strings.ReplaceAll(config, "{{SERVER_NAME}}", f.Host)

	config = fmt.Sprintf(
		"# Finding: %s\n# Detected issue: %s\n# Remediation: %s\n\n%s",
		f.ID,
		f.Issue,
		remediation.Action,
		config,
	)

	return config
}
