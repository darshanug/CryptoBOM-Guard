package main

import "testing"

func TestKeyExchangeFromCipherSuite(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE"},
		{"TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE"},
		{"TLS_RSA_WITH_AES_128_GCM_SHA256", "RSA"},
	}
	for _, test := range tests {
		got := keyExchangeFromCipherSuite(test.name)
		if got == nil || *got != test.want {
			t.Errorf("keyExchangeFromCipherSuite(%q) = %v, want %q", test.name, got, test.want)
		}
	}
}

func TestTLS13CipherSuiteHasUnknownKeyExchange(t *testing.T) {
	if got := keyExchangeFromCipherSuite("TLS_AES_128_GCM_SHA256"); got != nil {
		t.Errorf("TLS 1.3 cipher suite must not imply a key exchange, got %q", *got)
	}
}
