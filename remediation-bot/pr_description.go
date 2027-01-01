package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

func buildPRDescription(recommendations []Recommendation) string {
	var b strings.Builder
	b.WriteString("Automated TLS remediation proposals. Please review before merging.\n")
	for _, r := range recommendations {
		if r.Status != "generated" {
			continue
		}
		endpoint := r.Host
		if _, _, err := net.SplitHostPort(endpoint); err != nil {
			endpoint = net.JoinHostPort(endpoint, strconv.Itoa(r.Port))
		}
		fmt.Fprintf(&b, "\n### %s: %s on %s\n", r.FindingID, r.Service, endpoint)
		fmt.Fprintf(&b, "- Weakness: %s\n", strings.Join(strings.Fields(r.Issue), " "))
		fmt.Fprintf(&b, "- Risk: %s severity\n", r.Severity)
		if r.RiskScore != nil {
			fmt.Fprintf(&b, "- Risk score: %.0f/100\n", *r.RiskScore)
		}
		fmt.Fprintf(&b, "- Proposed change: %s. %s\n", r.Action, r.Reason)
		fmt.Fprintf(&b, "- Configuration file: `%s`\n", r.ConfigFile)
	}
	return b.String()
}
