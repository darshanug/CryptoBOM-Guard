// Finding: TLS-003
// Detected issue: Outdated TLS configuration
// Remediation: Disable legacy TLS protocols

// CryptoBOM-Guard: Secure Go TLS Configuration
// Supports hybrid post-quantum key exchange with classical compatibility.

package main

import "crypto/tls"

func SecureTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,

		CurvePreferences: []tls.CurveID{
			// Hybrid post-quantum groups (TLS 1.3).
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,

			// Classical compatibility groups.
			tls.X25519,
			tls.CurveP256,
			tls.CurveP384,
		},
	}
}
