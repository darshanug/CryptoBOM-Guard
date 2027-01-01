package main

// reportedHost returns the host exactly as the scanner reported it,
// so that downstream tools can match recommendations to findings.
func reportedHost(f Finding) string {
	if f.ReportedHost != "" {
		return f.ReportedHost
	}
	return f.Host
}
