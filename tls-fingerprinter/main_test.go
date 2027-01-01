package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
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

func buildTestServerHello(group uint16, declaredKeyExchangeLength uint16, actualKeyExchangeLength int) []byte {
	extensions := []byte{
		0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // TLS 1.3 supported_versions
	}

	keyShareData := []byte{
		byte(group >> 8), byte(group),
		byte(declaredKeyExchangeLength >> 8), byte(declaredKeyExchangeLength),
	}
	keyShareData = append(keyShareData, make([]byte, actualKeyExchangeLength)...)

	keyShare := []byte{
		0x00, 0x33,
		byte(len(keyShareData) >> 8), byte(len(keyShareData)),
	}
	keyShare = append(keyShare, keyShareData...)
	extensions = append(extensions, keyShare...)

	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, 0x13, 0x02, 0x00)

	body = append(body, byte(len(extensions)>>8), byte(len(extensions)))
	body = append(body, extensions...)

	handshake := []byte{
		0x02,
		byte(len(body) >> 16),
		byte(len(body) >> 8),
		byte(len(body)),
	}
	handshake = append(handshake, body...)

	record := []byte{
		0x16, 0x03, 0x03,
		byte(len(handshake) >> 8),
		byte(len(handshake)),
	}
	return append(record, handshake...)
}

func TestParseServerHelloNegotiatedGroups(t *testing.T) {
	tests := []struct {
		name  string
		group uint16
		want  string
	}{
		{"Hybrid X25519 ML-KEM", 0x11EC, "X25519MLKEM768"},
		{"Conventional X25519", 0x001D, "X25519"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := buildTestServerHello(tt.group, 4, 4)

			ok, _, _, version, group := parseServerHello(payload)

			if !ok {
				t.Fatal("expected valid ServerHello")
			}
			if version != 0x0304 {
				t.Errorf("version = 0x%04x, want TLS 1.3", version)
			}
			if group != tt.group {
				t.Errorf("group = 0x%04x, want 0x%04x", group, tt.group)
			}
			if got := supportedGroupName(group); got != tt.want {
				t.Errorf("group name = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseServerHelloRejectsMalformedKeyShare(t *testing.T) {
	payload := buildTestServerHello(0x11EC, 8, 4)

	ok, _, _, _, group := parseServerHello(payload)

	if ok {
		t.Fatal("expected malformed key_share to be rejected")
	}
	if group != 0 {
		t.Errorf("malformed key_share should not produce a group, got 0x%04x", group)
	}
}

func TestParseServerHelloRejectsMalformedSupportedVersions(t *testing.T) {
	payload := buildTestServerHello(0x11EC, 4, 4)

	// Change supported_versions extension length from 2 to 1.
	payload[52] = 0x00
	payload[53] = 0x01

	ok, _, _, _, _ := parseServerHello(payload)

	if ok {
		t.Fatal("expected malformed supported_versions extension to be rejected")
	}
}

func TestParseServerHelloRejectsTrailingMalformedExtensionBytes(t *testing.T) {
	payload := buildTestServerHello(0x11EC, 4, 4)

	payload = append(payload, 0x00)

	recordLength := binary.BigEndian.Uint16(payload[3:5])
	binary.BigEndian.PutUint16(payload[3:5], recordLength+1)

	handshakeLength := int(payload[6])<<16 |
		int(payload[7])<<8 |
		int(payload[8])
	handshakeLength++
	payload[6] = byte(handshakeLength >> 16)
	payload[7] = byte(handshakeLength >> 8)
	payload[8] = byte(handshakeLength)

	extensionsLength := binary.BigEndian.Uint16(payload[47:49])
	binary.BigEndian.PutUint16(payload[47:49], extensionsLength+1)

	ok, _, _, _, _ := parseServerHello(payload)
	if ok {
		t.Fatal("expected malformed trailing extension bytes to be rejected")
	}
}

func TestAttachCertificatePreservesActiveMetadataSource(t *testing.T) {
	der := createTestCertificate(t)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	host := "127.0.0.1"
	hostWithPort := "127.0.0.1:8443"

	stats := packetStats{
		hosts: map[string]string{"connection-1": host},
		findings: []TLSFinding{
			{
				Source:                    "tls",
				Host:                      &hostWithPort,
				CertificateMetadataSource: "active_inspection",
			},
		},
	}

	attachCertificateToFinding(
		&stats, "connection-1", layers.TCPPort(8443), cert,
	)

	if got := stats.findings[0].CertificateMetadataSource; got != "active_inspection" {
		t.Errorf("metadata source = %q, want active_inspection", got)
	}
}

func TestInspectCertificateSelfSigned(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {},
	))
	defer server.Close()

	address := server.Listener.Addr().(*net.TCPAddr)

	cert, validity, verificationStatus, verificationError, err :=
		inspectCertificate(address.IP.String(), "example.com", uint16(address.Port))

	if err != nil {
		t.Fatalf("inspectCertificate returned error: %v", err)
	}
	if cert == nil {
		t.Fatal("expected certificate metadata")
	}
	hasExampleSAN := false
	for _, name := range cert.DNSNames {
		if name == "example.com" {
			hasExampleSAN = true
			break
		}
	}
	if !hasExampleSAN {
		t.Errorf("certificate DNS names = %v, want example.com", cert.DNSNames)
	}
	if validity != "valid" {
		t.Errorf("validity = %q, want valid", validity)
	}
	if verificationStatus != "failed" {
		t.Errorf("verification status = %q, want failed", verificationStatus)
	}
	if verificationError == "" {
		t.Error("expected a trust verification error for self-signed certificate")
	}
}

func TestCipherSuiteNames(t *testing.T) {
	got := cipherSuiteNames([]uint16{0x1301, 0x00ff})
	want := []string{
		"TLS_AES_128_GCM_SHA256",
		"Unknown (0x00ff)",
	}

	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestSupportedGroupNames(t *testing.T) {
	got := supportedGroupNames([]uint16{0x11ec, 0x001d, 0xffff})
	want := []string{
		"X25519MLKEM768",
		"X25519",
		"Unknown (0xffff)",
	}

	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestUint16Pointer(t *testing.T) {
	if got := uint16Pointer(0); got != nil {
		t.Fatalf("zero group ID should return nil, got %v", *got)
	}

	got := uint16Pointer(0x11ec)
	if got == nil || *got != 0x11ec {
		t.Fatalf("hybrid group ID pointer = %v, want 0x11ec", got)
	}
}

func TestFindingJSONSerializationTLSFields(t *testing.T) {
	gid := uint16(0x11ec)
	host := "127.0.0.1:8460"
	f := TLSFinding{
		Source:                "tls",
		Host:                  &host,
		Algorithm:             "AES",
		OfferedCipherSuites:   []string{"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"},
		OfferedCipherSuiteIDs: []uint16{0x1302, 0x1301},
		SupportedGroups:       []string{"X25519MLKEM768"},
		SupportedGroupIDs:     []uint16{0x11ec},
		NegotiatedGroup:       "X25519MLKEM768",
		NegotiatedGroupID:     &gid,
		CertificateDNSNames:   []string{"localhost", "example.com"},
	}

	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}

	for _, key := range []string{
		"offered_cipher_suites",
		"offered_cipher_suite_ids",
		"supported_groups",
		"supported_group_ids",
		"certificate_dns_names",
	} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("missing expected JSON field %q in %s", key, string(raw))
		}
	}

	minHost := "127.0.0.1:443"
	minimal := TLSFinding{Source: "tls", Host: &minHost, Algorithm: "AES"}
	minRaw, err := json.Marshal(minimal)
	if err != nil {
		t.Fatalf("marshal minimal failed: %v", err)
	}
	var minDecoded map[string]any
	if err := json.Unmarshal(minRaw, &minDecoded); err != nil {
		t.Fatalf("unmarshal minimal failed: %v", err)
	}
	for _, key := range []string{
		"offered_cipher_suites",
		"offered_cipher_suite_ids",
		"supported_groups",
		"supported_group_ids",
		"certificate_dns_names",
	} {
		if _, ok := minDecoded[key]; ok {
			t.Errorf("expected optional field %q to be omitted when empty", key)
		}
	}
}
