package main

import (
	"strings"
	"testing"
)

func TestBuildPRDescription(t *testing.T) {
	got := buildPRDescription([]Recommendation{
		{FindingID: "A", Service: "nginx", Host: "example.com", Port: 443, Issue: "TLS 1.0 enabled", Severity: "high", ConfigFile: "A-nginx.conf", Status: "generated"},
		{FindingID: "B", Status: "skipped"},
	})
	for _, want := range []string{"nginx on example.com:443", "TLS 1.0 enabled", "high severity", "A-nginx.conf"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(got, "### B") {
		t.Error("skipped finding included")
	}
}
