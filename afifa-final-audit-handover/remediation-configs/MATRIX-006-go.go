// Finding: MATRIX-006
// Detected issue: Weak cipher suite detected
// Remediation: Disable weak cipher suites

// CryptoBOM-Guard: Secure Go TLS Configuration
// Supports hybrid post-quantum key exchange with classical compatibility.

package main

import "crypto/tls"

func SecureTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,

		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},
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
