package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
)

func TestCipherSuiteDetails(t *testing.T) {
	tests := []struct {
		name        string
		keyExchange string
		encryption  string
		mac         string
	}{
		{
			name:        "TLS_RSA_WITH_AES_128_CBC_SHA",
			keyExchange: "RSA",
			encryption:  "AES-128-CBC",
			mac:         "SHA-1",
		},
		{
			name:        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
			keyExchange: "ECDHE",
			encryption:  "AES-128-GCM",
			mac:         "",
		},
		{
			name:        "TLS_AES_128_GCM_SHA256",
			keyExchange: "",
			encryption:  "AES-128-GCM",
			mac:         "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyExchange, encryption, mac := cipherSuiteDetails(tt.name)

			if keyExchange != tt.keyExchange {
				t.Errorf("key exchange: got %q, want %q", keyExchange, tt.keyExchange)
			}
			if encryption != tt.encryption {
				t.Errorf("encryption: got %q, want %q", encryption, tt.encryption)
			}
			if mac != tt.mac {
				t.Errorf("MAC: got %q, want %q", mac, tt.mac)
			}
		})
	}
}

func TestTLSVersionName(t *testing.T) {
	tests := []struct {
		version uint16
		want    string
	}{
		{0x0301, "TLS 1.0"},
		{0x0302, "TLS 1.1"},
		{0x0303, "TLS 1.2"},
		{0x0304, "TLS 1.3"},
	}

	for _, tt := range tests {
		if got := tlsVersionName(tt.version); got != tt.want {
			t.Errorf("tlsVersionName(0x%04x) = %q, want %q",
				tt.version, got, tt.want)
		}
	}
}

func TestClassifyCipherSuite(t *testing.T) {
	algorithm, keySize, ok := classifyCipherSuite(
		"TLS_RSA_WITH_AES_128_CBC_SHA",
	)

	if !ok {
		t.Fatal("expected cipher suite to be classified")
	}
	if algorithm != "AES" || keySize != 128 {
		t.Errorf("got algorithm=%q keySize=%d, want AES and 128",
			algorithm, keySize)
	}
}

func createTestCertificate(t *testing.T) []byte {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "localhost",
		},
		DNSNames:  []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
	}

	der, err := x509.CreateCertificate(
		rand.Reader, &template, &template,
		&privateKey.PublicKey, privateKey,
	)
	if err != nil {
		t.Fatal(err)
	}

	return der
}

func createCertificateTLSRecord(der []byte) []byte {
	certEntry := make([]byte, 3+len(der))
	certEntry[0] = byte(len(der) >> 16)
	certEntry[1] = byte(len(der) >> 8)
	certEntry[2] = byte(len(der))
	copy(certEntry[3:], der)

	body := make([]byte, 3+len(certEntry))
	body[0] = byte(len(certEntry) >> 16)
	body[1] = byte(len(certEntry) >> 8)
	body[2] = byte(len(certEntry))
	copy(body[3:], certEntry)

	handshake := make([]byte, 4+len(body))
	handshake[0] = 11
	handshake[1] = byte(len(body) >> 16)
	handshake[2] = byte(len(body) >> 8)
	handshake[3] = byte(len(body))
	copy(handshake[4:], body)

	record := make([]byte, 5+len(handshake))
	record[0] = 22
	binary.BigEndian.PutUint16(record[1:3], 0x0303)
	binary.BigEndian.PutUint16(record[3:5], uint16(len(handshake)))
	copy(record[5:], handshake)

	return record
}

func TestParseCertificateFromTLSRecords(t *testing.T) {
	der := createTestCertificate(t)
	record := createCertificateTLSRecord(der)

	cert, err := parseCertificateFromTLSRecords(record)
	if err != nil {
		t.Fatal(err)
	}

	if cert.Subject.CommonName != "localhost" {
		t.Errorf("subject = %q, want localhost",
			cert.Subject.CommonName)
	}

	if cert.PublicKeyAlgorithm != x509.RSA {
		t.Errorf("public key algorithm = %v, want RSA",
			cert.PublicKeyAlgorithm)
	}

	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "localhost" {
		t.Errorf("unexpected DNS names: %v", cert.DNSNames)
	}
}

func TestParseCertificateRejectsInvalidMessage(t *testing.T) {
	invalid := []byte{
		22, 3, 3, 0, 8,
		11, 0, 0, 4,
		0, 0, 0, 0,
	}

	_, err := parseCertificateFromTLSRecords(invalid)
	if err == nil {
		t.Fatal("expected invalid certificate message to be rejected")
	}
}

func TestParseCertificateMissingMessage(t *testing.T) {
	_, err := parseCertificateFromTLSRecords(nil)
	if err == nil {
		t.Fatal("expected missing certificate message error")
	}
}

func TestAttachCertificateToFinding(t *testing.T) {
	der := createTestCertificate(t)

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	host := "127.0.0.1"
	hostWithPort := "127.0.0.1:8443"

	stats := packetStats{
		hosts: map[string]string{
			"connection-1": host,
		},
		findings: []TLSFinding{
			{
				Source: "tls",
				Host:   &hostWithPort,
			},
		},
	}

	attachCertificateToFinding(
		&stats,
		"connection-1",
		layers.TCPPort(8443),
		cert,
	)

	finding := stats.findings[0]

	if finding.CertificateSubject != "CN=localhost" {
		t.Errorf("unexpected subject: %q",
			finding.CertificateSubject)
	}

	if finding.CertificatePublicKeyAlgorithm != "RSA" {
		t.Errorf("unexpected public key algorithm: %q",
			finding.CertificatePublicKeyAlgorithm)
	}

	if finding.CertificatePublicKeySize == nil ||
		*finding.CertificatePublicKeySize != 2048 {
		t.Error("expected RSA public key size of 2048 bits")
	}
}
