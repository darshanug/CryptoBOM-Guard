// INTENTIONAL WEAK CRYPTO (test fixture)
package main

import "crypto/tls"

func weakTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS10,
	}
}
