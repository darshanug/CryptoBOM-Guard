package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage:")
		fmt.Println("  Offline: go run main.go <pcap-file>")
		fmt.Println("  Live:    go run main.go -live <interface>")
		return
	}

	if os.Args[1] == "-live" {
		if len(os.Args) < 3 {
			fmt.Println("Please specify a network interface.")
			return
		}
		captureLive(os.Args[2])
		return
	}

	analyzePCAP(os.Args[1])
}

func analyzePCAP(filename string) {
	file, err := os.Open(filename)
	if err != nil {
		fmt.Println("Error opening file:", err)
		return
	}
	defer file.Close()

	reader, err := pcapgo.NewReader(file)
	if err != nil {
		fmt.Println("Error reading PCAP:", err)
		return
	}

	stats := packetStats{
		hosts: make(map[string]string),
	}

	for {
		data, _, err := reader.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			fmt.Println("Error reading packet:", err)
			return
		}

		processPacket(data, reader.LinkType(), &stats, true)
	}

	fmt.Println("\nPCAP Analysis Complete")
	fmt.Println("File:", filename)
	printStats(stats)

	if err := writeTLSFindings(stats.findings); err != nil {
		fmt.Println("Error writing TLS findings:", err)
	}
}

func captureLive(device string) {
	handle, err := pcap.OpenLive(
		device,
		65536,
		true,
		pcap.BlockForever,
	)
	if err != nil {
		fmt.Println("Error opening interface:", err)
		return
	}
	defer handle.Close()

	fmt.Println("Live packet capture started on:", device)
	fmt.Println("Press Ctrl+C to stop.")

	stats := packetStats{
		hosts: make(map[string]string),
	}
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	packets := packetSource.Packets()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	defer signal.Stop(stop)

capture:
	for {
		select {
		case packet, ok := <-packets:
			if !ok {
				break capture
			}
			processPacket(packet.Data(), handle.LinkType(), &stats, false)
		case <-stop:
			break capture
		}
	}

	printStats(stats)
	if err := writeTLSFindings(stats.findings); err != nil {
		fmt.Println("Error writing TLS findings:", err)
	}
}

type TLSFinding struct {
	Source                        string   `json:"source"`
	File                          *string  `json:"file"`
	Host                          *string  `json:"host"`
	Line                          *int     `json:"line"`
	Algorithm                     string   `json:"algorithm"`
	Library                       *string  `json:"library"`
	KeySize                       *int     `json:"key_size"`
	Severity                      string   `json:"severity"`
	Protocol                      string   `json:"protocol,omitempty"`
	CipherSuite                   string   `json:"cipher_suite,omitempty"`
	KeyExchange                   string   `json:"key_exchange,omitempty"`
	EncryptionAlgorithm           string   `json:"encryption_algorithm,omitempty"`
	MACAlgorithm                  string   `json:"mac_algorithm,omitempty"`
	CertificateSubject            string   `json:"certificate_subject,omitempty"`
	CertificateIssuer             string   `json:"certificate_issuer,omitempty"`
	CertificateDNSNames           []string `json:"certificate_dns_names,omitempty"`
	CertificateNotBefore          string   `json:"certificate_not_before,omitempty"`
	CertificateNotAfter           string   `json:"certificate_not_after,omitempty"`
	CertificateSignatureAlgorithm string   `json:"certificate_signature_algorithm,omitempty"`
	CertificatePublicKeyAlgorithm string   `json:"certificate_public_key_algorithm,omitempty"`
	CertificatePublicKeySize      *int     `json:"certificate_public_key_size,omitempty"`
	CertificateMetadataSource     string   `json:"certificate_metadata_source,omitempty"`
	CertificateValidityStatus     string   `json:"certificate_validity_status,omitempty"`
	CertificateVerificationStatus string   `json:"certificate_verification_status,omitempty"`
	CertificateVerificationError  string   `json:"certificate_verification_error,omitempty"`
	ID                            string   `json:"id"`
	Port                          int      `json:"port"`
	Issue                         string   `json:"issue,omitempty"`
	Evidence                      string   `json:"evidence,omitempty"`
	NegotiatedGroup               string   `json:"negotiated_group,omitempty"`
	NegotiatedGroupID             *uint16  `json:"negotiated_group_id,omitempty"`
	OfferedCipherSuites           []string `json:"offered_cipher_suites,omitempty"`
	OfferedCipherSuiteIDs         []uint16 `json:"offered_cipher_suite_ids,omitempty"`
	SupportedGroups               []string `json:"supported_groups,omitempty"`
	SupportedGroupIDs             []uint16 `json:"supported_group_ids,omitempty"`
}

type packetStats struct {
	totalPackets     int
	tcpPackets       int
	tcpDataPackets   int
	tlsRecords       int
	handshakeRecords int
	findings         []TLSFinding
	hosts            map[string]string
	clientHello      map[string]clientHelloMetadata
}

type clientHelloMetadata struct {
	cipherSuites    []uint16
	supportedGroups []uint16
}

func connectionKey(packet gopacket.Packet, tcp *layers.TCP) string {
	network := packet.NetworkLayer()
	if network == nil {
		return ""
	}

	src := fmt.Sprintf("%s:%s", network.NetworkFlow().Src(), tcp.SrcPort)
	dst := fmt.Sprintf("%s:%s", network.NetworkFlow().Dst(), tcp.DstPort)

	if src < dst {
		return src + "|" + dst
	}
	return dst + "|" + src
}

func processPacket(data []byte, linkType layers.LinkType, stats *packetStats, inspectCert bool) {
	stats.totalPackets++

	packet := gopacket.NewPacket(data, linkType, gopacket.Default)
	tcpLayer := packet.Layer(layers.LayerTypeTCP)

	if tcpLayer == nil {
		return
	}

	stats.tcpPackets++
	tcp := tcpLayer.(*layers.TCP)
	key := connectionKey(packet, tcp)
	payload := tcp.LayerPayload()

	if len(payload) > 0 {
		stats.tcpDataPackets++
	}

	if isServerHello, legacy, cipher, negotiated, group := parseServerHello(payload); isServerHello {
		fmt.Println("\nServerHello Detected!")
		fmt.Printf("Legacy TLS Version: 0x%04x\n", legacy)
		fmt.Printf("Negotiated TLS Version: 0x%04x\n", negotiated)
		fmt.Printf("Selected Cipher Suite: 0x%04x - %s\n",
			cipher, cipherSuiteName(cipher))

		negotiatedGroupName := ""
		if group != 0 {
			negotiatedGroupName = supportedGroupName(group)
			fmt.Printf("Negotiated Key Exchange Group: 0x%04x - %s\n",
				group, negotiatedGroupName)
		}
		if host, exists := stats.hosts[key]; exists {
			suiteName := cipherSuiteName(cipher)
			algorithm, keySize, ok := classifyCipherSuite(suiteName)

			if ok {
				keyExchange, encryption, mac := cipherSuiteDetails(suiteName)
				if negotiated == 0x0304 && negotiatedGroupName != "" {
					keyExchange = negotiatedGroupName
				}
				hostWithPort := net.JoinHostPort(
					host,
					fmt.Sprintf("%d", tcp.SrcPort),
				)

				issue := "TLS configuration observed; no supported remediation rule identified"

				if strings.EqualFold(tlsVersionName(negotiated), "TLS 1.0") ||
					strings.EqualFold(tlsVersionName(negotiated), "TLS 1.1") {
					issue = tlsVersionName(negotiated) + " enabled"
				}

				findingID := fmt.Sprintf(
					"TLS-%s-%d-%04X",
					strings.ReplaceAll(host, ".", "-"),
					tcp.SrcPort,
					cipher,
				)

				evidence := fmt.Sprintf(
					"Negotiated protocol: %s; Cipher suite: %s; Key exchange: %s; Encryption: %s; MAC: %s; Negotiated group: %s",
					tlsVersionName(negotiated),
					suiteName,
					keyExchange,
					encryption,
					mac,
					negotiatedGroupName,
				)

				stats.findings = append(stats.findings, TLSFinding{
					ID:                    findingID,
					Source:                "tls",
					File:                  nil,
					Host:                  &hostWithPort,
					Line:                  nil,
					Algorithm:             algorithm,
					Library:               nil,
					KeySize:               &keySize,
					Severity:              "unknown",
					Port:                  int(tcp.SrcPort),
					Issue:                 issue,
					Evidence:              evidence,
					Protocol:              tlsVersionName(negotiated),
					CipherSuite:           suiteName,
					KeyExchange:           keyExchange,
					EncryptionAlgorithm:   encryption,
					MACAlgorithm:          mac,
					NegotiatedGroup:       negotiatedGroupName,
					NegotiatedGroupID:     uint16Pointer(group),
					OfferedCipherSuites:   cipherSuiteNames(stats.clientHello[key].cipherSuites),
					OfferedCipherSuiteIDs: append([]uint16(nil), stats.clientHello[key].cipherSuites...),
					SupportedGroups:       supportedGroupNames(stats.clientHello[key].supportedGroups),
					SupportedGroupIDs:     append([]uint16(nil), stats.clientHello[key].supportedGroups...),
				})

				if inspectCert {
					targetHost := host
					if network := packet.NetworkLayer(); network != nil {
						targetHost = network.NetworkFlow().Src().String()
					}

					cert, validity, verificationStatus, verificationError, err :=
						inspectCertificate(targetHost, host, uint16(tcp.SrcPort))
					if err != nil {
						fmt.Println("Active certificate inspection failed:", err)
					} else {
						attachCertificateToFinding(stats, key, tcp.SrcPort, cert)
						attachActiveCertificateStatus(
							stats, hostWithPort, validity,
							verificationStatus, verificationError,
						)
					}
				}
			}
		}
	}

	if cert, err := parseCertificateFromTLSRecords(payload); err == nil {
		attachCertificateToFinding(stats, key, tcp.SrcPort, cert)
	}

	if len(payload) < 5 {
		return
	}

	contentType := payload[0]
	version := binary.BigEndian.Uint16(payload[1:3])
	recordLength := binary.BigEndian.Uint16(payload[3:5])

	validType := contentType >= 20 && contentType <= 23
	validVersion := version >= 0x0301 && version <= 0x0304
	validLength := int(recordLength) <= len(payload)-5

	if !validType || !validVersion || !validLength {
		return
	}

	stats.tlsRecords++

	if contentType == 22 {
		stats.handshakeRecords++

		isClientHello, version, cipherSuites, serverName,
			supportedVersions, supportedGroups := parseClientHello(payload)

		if isClientHello {
			if key != "" {
				if stats.clientHello == nil {
					stats.clientHello = make(map[string]clientHelloMetadata)
				}
				stats.clientHello[key] = clientHelloMetadata{
					cipherSuites:    append([]uint16(nil), cipherSuites...),
					supportedGroups: append([]uint16(nil), supportedGroups...),
				}
			}
			if key != "" {
				host := serverName

				if host == "" {
					network := packet.NetworkLayer()
					if network != nil {
						host = network.NetworkFlow().Dst().String()
					}
				}

				if host != "" {
					stats.hosts[key] = host
				}
			}

			fmt.Println("\nClientHello Detected!")
			fmt.Printf("Legacy TLS Version: 0x%04x\n", version)
			fmt.Println("Server Name (SNI):", serverName)

			fmt.Println("Supported TLS Versions:")
			for _, v := range supportedVersions {
				fmt.Printf("  0x%04x\n", v)
			}

			fmt.Println("Supported Groups:")
			for _, group := range supportedGroups {
				fmt.Printf("  0x%04x - %s\n",
					group, supportedGroupName(group))
			}

			fmt.Println("Cipher Suites Offered:")
			for _, cipher := range cipherSuites {
				fmt.Printf("  0x%04x - %s\n",
					cipher, cipherSuiteName(cipher))
			}

		}
	}
}

func printStats(stats packetStats) {
	fmt.Println("Total packets:", stats.totalPackets)
	fmt.Println("TCP packets:", stats.tcpPackets)
	fmt.Println("TCP packets containing data:", stats.tcpDataPackets)
	fmt.Println("TLS records detected:", stats.tlsRecords)
	fmt.Println("TLS handshake records:", stats.handshakeRecords)
}

func parseClientHello(payload []byte) (bool, uint16, []uint16, string, []uint16, []uint16) {
	// Check that this is a TLS handshake record.
	if len(payload) < 9 || payload[0] != 22 {
		return false, 0, nil, "", nil, nil
	}

	recordLength := int(binary.BigEndian.Uint16(payload[3:5]))

	if recordLength > len(payload)-5 {
		return false, 0, nil, "", nil, nil
	}

	handshake := payload[5 : 5+recordLength]

	// ClientHello message type is 1.
	if len(handshake) < 4 || handshake[0] != 1 {
		return false, 0, nil, "", nil, nil
	}

	// Read the handshake message length (3 bytes).
	handshakeLength := int(handshake[1])<<16 |
		int(handshake[2])<<8 |
		int(handshake[3])

	if handshakeLength > len(handshake)-4 {
		return false, 0, nil, "", nil, nil
	}

	body := handshake[4 : 4+handshakeLength]

	if len(body) < 35 {
		return false, 0, nil, "", nil, nil
	}

	// Read legacy version.
	legacyVersion := binary.BigEndian.Uint16(body[0:2])

	// Skip version, random, and session ID.
	offset := 34
	sessionIDLength := int(body[offset])
	offset++

	if offset+sessionIDLength+2 > len(body) {
		return false, 0, nil, "", nil, nil
	}

	offset += sessionIDLength

	// Read cipher suites.
	cipherLength := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2

	if cipherLength == 0 || cipherLength%2 != 0 ||
		offset+cipherLength > len(body) {
		return false, 0, nil, "", nil, nil
	}

	var cipherSuites []uint16

	for i := offset; i < offset+cipherLength; i += 2 {
		cipher := binary.BigEndian.Uint16(body[i : i+2])
		cipherSuites = append(cipherSuites, cipher)
	}

	serverName, supportedVersions, supportedGroups := parseClientHelloExtensions(body, offset+cipherLength)

	return true, legacyVersion, cipherSuites, serverName, supportedVersions, supportedGroups
}

func classifyCipherSuite(name string) (string, int, bool) {
	if strings.Contains(name, "CHACHA20") {
		return "CHACHA20", 256, true
	}
	if strings.Contains(name, "AES_256") {
		return "AES", 256, true
	}
	if strings.Contains(name, "AES_128") {
		return "AES", 128, true
	}
	return "", 0, false
}

func cipherSuiteDetails(name string) (string, string, string) {
	switch name {
	case "TLS_RSA_WITH_AES_128_CBC_SHA":
		return "RSA", "AES-128-CBC", "SHA-1"

	case "TLS_RSA_WITH_AES_256_CBC_SHA":
		return "RSA", "AES-256-CBC", "SHA-1"

	case "TLS_RSA_WITH_AES_128_CBC_SHA256":
		return "RSA", "AES-128-CBC", "SHA-256"

	case "TLS_RSA_WITH_AES_256_CBC_SHA256":
		return "RSA", "AES-256-CBC", "SHA-256"

	case "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA":
		return "ECDHE", "AES-128-CBC", "SHA-1"

	case "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA":
		return "ECDHE", "AES-256-CBC", "SHA-1"

	case "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256":
		return "ECDHE", "AES-128-GCM", ""

	case "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384":
		return "ECDHE", "AES-256-GCM", ""

	case "TLS_AES_128_GCM_SHA256":
		return "", "AES-128-GCM", ""

	case "TLS_AES_256_GCM_SHA384":
		return "Negotiated separately", "AES-256-GCM", ""

	case "TLS_CHACHA20_POLY1305_SHA256":
		return "Negotiated separately", "CHACHA20-POLY1305", ""
	}

	return "Unknown", "Unknown", ""
}

func tlsVersionName(version uint16) string {
	switch version {
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("Unknown (0x%04x)", version)
	}
}

func cipherSuiteName(id uint16) string {
	names := map[uint16]string{
		0x1301: "TLS_AES_128_GCM_SHA256",
		0x1302: "TLS_AES_256_GCM_SHA384",
		0x1303: "TLS_CHACHA20_POLY1305_SHA256",
		0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
		0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
		0x009f: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
		0xcca9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
		0xcca8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		0xccaa: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		0x009e: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
		0xc024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
		0xc028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
		0x006b: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
		0xc023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
		0xc027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
		0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
		0xc00a: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
		0xc014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
		0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
		0xc009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
		0xc013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
		0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
		0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384",
		0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256",
		0x003d: "TLS_RSA_WITH_AES_256_CBC_SHA256",
		0x003c: "TLS_RSA_WITH_AES_128_CBC_SHA256",
		0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
		0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA",
	}

	if name, ok := names[id]; ok {
		return name
	}

	return "Unknown cipher suite"
}

func parseClientHelloExtensions(body []byte, offset int) (string, []uint16, []uint16) {
	var serverName string
	var supportedVersions []uint16
	var supportedGroups []uint16

	// Skip compression methods.
	if offset >= len(body) {
		return serverName, supportedVersions, supportedGroups
	}

	compressionLength := int(body[offset])
	offset++

	if offset+compressionLength+2 > len(body) {
		return serverName, supportedVersions, supportedGroups
	}

	offset += compressionLength

	// Read extensions length.
	extensionsLength := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2

	if extensionsLength > len(body)-offset {
		return serverName, supportedVersions, supportedGroups
	}

	extensions := body[offset : offset+extensionsLength]

	for len(extensions) >= 4 {
		extensionType := binary.BigEndian.Uint16(extensions[0:2])
		extensionLength := int(binary.BigEndian.Uint16(extensions[2:4]))

		if extensionLength > len(extensions)-4 {
			break
		}

		extensionData := extensions[4 : 4+extensionLength]

		switch extensionType {
		case 0: // SNI
			if len(extensionData) >= 5 {
				nameType := extensionData[2]
				nameLength := int(binary.BigEndian.Uint16(extensionData[3:5]))

				if nameType == 0 && nameLength <= len(extensionData)-5 {
					serverName = string(extensionData[5 : 5+nameLength])
				}
			}

		case 10: // Supported Groups
			if len(extensionData) >= 2 {
				groupsLength := int(binary.BigEndian.Uint16(extensionData[0:2]))

				if groupsLength <= len(extensionData)-2 && groupsLength%2 == 0 {
					for i := 2; i < 2+groupsLength; i += 2 {
						group := binary.BigEndian.Uint16(extensionData[i : i+2])
						supportedGroups = append(supportedGroups, group)
					}
				}
			}

		case 43: // Supported Versions
			if len(extensionData) >= 1 {
				versionsLength := int(extensionData[0])

				if versionsLength <= len(extensionData)-1 && versionsLength%2 == 0 {
					for i := 1; i < 1+versionsLength; i += 2 {
						version := binary.BigEndian.Uint16(extensionData[i : i+2])
						supportedVersions = append(supportedVersions, version)
					}
				}
			}
		}

		extensions = extensions[4+extensionLength:]
	}

	return serverName, supportedVersions, supportedGroups
}

func uint16Pointer(value uint16) *uint16 {
	if value == 0 {
		return nil
	}
	return &value
}

func cipherSuiteNames(ids []uint16) []string {
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		name := cipherSuiteName(id)
		if name == "Unknown cipher suite" {
			name = fmt.Sprintf("Unknown (0x%04x)", id)
		}
		names = append(names, name)
	}
	return names
}

func supportedGroupNames(ids []uint16) []string {
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		name := supportedGroupName(id)
		if name == "Unknown supported group" {
			name = fmt.Sprintf("Unknown (0x%04x)", id)
		}
		names = append(names, name)
	}
	return names
}

func supportedGroupName(id uint16) string {
	names := map[uint16]string{
		0x0017: "secp256r1",
		0x0018: "secp384r1",
		0x0019: "secp521r1",
		0x001D: "X25519",
		0x001E: "X448",
		0x0100: "ffdhe2048",
		0x0101: "ffdhe3072",
		0x0102: "ffdhe4096",
		0x0103: "ffdhe6144",
		0x0104: "ffdhe8192",
		0x11EC: "X25519MLKEM768",
		0x11EB: "SecP256r1MLKEM768",
		0x11ED: "SecP384r1MLKEM1024",
	}

	if name, ok := names[id]; ok {
		return name
	}

	return "Unknown supported group"
}

func parseServerHello(payload []byte) (bool, uint16, uint16, uint16, uint16) {
	if len(payload) < 9 || payload[0] != 22 {
		return false, 0, 0, 0, 0
	}

	recordLength := int(binary.BigEndian.Uint16(payload[3:5]))
	if recordLength > len(payload)-5 {
		return false, 0, 0, 0, 0
	}

	handshake := payload[5 : 5+recordLength]
	if len(handshake) < 4 || handshake[0] != 2 {
		return false, 0, 0, 0, 0
	}

	handshakeLength := int(handshake[1])<<16 |
		int(handshake[2])<<8 |
		int(handshake[3])

	if handshakeLength > len(handshake)-4 {
		return false, 0, 0, 0, 0
	}

	body := handshake[4 : 4+handshakeLength]
	if len(body) < 38 {
		return false, 0, 0, 0, 0
	}

	legacyVersion := binary.BigEndian.Uint16(body[0:2])

	offset := 34
	sessionIDLength := int(body[offset])
	offset++

	if offset+sessionIDLength+5 > len(body) {
		return false, 0, 0, 0, 0
	}

	offset += sessionIDLength
	cipherSuite := binary.BigEndian.Uint16(body[offset : offset+2])
	offset += 3

	if offset+2 > len(body) {
		return false, 0, 0, 0, 0
	}

	extensionsLength := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2

	if extensionsLength != len(body)-offset {
		return false, 0, 0, 0, 0
	}

	extensions := body[offset : offset+extensionsLength]
	var negotiatedVersion uint16
	var negotiatedGroup uint16

	for len(extensions) >= 4 {
		extensionType := binary.BigEndian.Uint16(extensions[0:2])
		extensionLength := int(binary.BigEndian.Uint16(extensions[2:4]))

		if extensionLength > len(extensions)-4 {
			return false, 0, 0, 0, 0
		}

		extensionData := extensions[4 : 4+extensionLength]

		switch extensionType {
		case 43: // supported_versions
			if extensionLength != 2 {
				return false, 0, 0, 0, 0
			}
			negotiatedVersion = binary.BigEndian.Uint16(extensionData)

		case 51: // key_share
			if extensionLength < 4 {
				return false, 0, 0, 0, 0
			}

			group := binary.BigEndian.Uint16(extensionData[0:2])
			keyExchangeLength := int(binary.BigEndian.Uint16(extensionData[2:4]))

			if keyExchangeLength == 0 || keyExchangeLength != extensionLength-4 {
				return false, 0, 0, 0, 0
			}
			negotiatedGroup = group
		}

		extensions = extensions[4+extensionLength:]
	}

	if len(extensions) != 0 {
		return false, 0, 0, 0, 0
	}

	if negotiatedVersion == 0 {
		negotiatedVersion = legacyVersion
	}

	return true, legacyVersion, cipherSuite, negotiatedVersion, negotiatedGroup
}

func parseCertificateFromTLSRecords(payload []byte) (*x509.Certificate, error) {
	offset := 0

	for offset+5 <= len(payload) {
		if payload[offset] != 22 {
			break
		}

		recordLength := int(binary.BigEndian.Uint16(payload[offset+3 : offset+5]))
		recordEnd := offset + 5 + recordLength

		if recordEnd > len(payload) {
			break
		}

		record := payload[offset+5 : recordEnd]

		for pos := 0; pos+4 <= len(record); {
			msgType := record[pos]
			msgLength := int(record[pos+1])<<16 |
				int(record[pos+2])<<8 |
				int(record[pos+3])

			msgEnd := pos + 4 + msgLength
			if msgEnd > len(record) {
				break
			}

			if msgType == 11 {
				body := record[pos+4 : msgEnd]

				if len(body) < 6 {
					return nil, fmt.Errorf("invalid certificate message")
				}

				listLength := int(body[0])<<16 |
					int(body[1])<<8 |
					int(body[2])

				if listLength > len(body)-3 {
					return nil, fmt.Errorf("invalid certificate list length")
				}

				if listLength < 3 {
					return nil, fmt.Errorf("empty certificate list")
				}

				certLength := int(body[3])<<16 |
					int(body[4])<<8 |
					int(body[5])

				if certLength == 0 || certLength > listLength-3 {
					return nil, fmt.Errorf("invalid certificate length")
				}

				return x509.ParseCertificate(body[6 : 6+certLength])
			}

			pos = msgEnd
		}

		offset = recordEnd
	}

	return nil, fmt.Errorf("certificate handshake not found")
}

func attachCertificateToFinding(
	stats *packetStats,
	key string,
	serverPort layers.TCPPort,
	cert *x509.Certificate,
) {
	host, exists := stats.hosts[key]
	if !exists {
		return
	}

	hostWithPort := net.JoinHostPort(
		host,
		fmt.Sprintf("%d", serverPort),
	)

	var publicKeySize int

	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		publicKeySize = key.N.BitLen()

	case *ecdsa.PublicKey:
		publicKeySize = key.Curve.Params().BitSize

	case ed25519.PublicKey:
		publicKeySize = len(key) * 8
	}

	for i := len(stats.findings) - 1; i >= 0; i-- {
		finding := &stats.findings[i]

		if finding.Host == nil || *finding.Host != hostWithPort {
			continue
		}

		if finding.CertificateMetadataSource == "" {
			finding.CertificateMetadataSource = "pcap"
		}
		finding.CertificateSubject = cert.Subject.String()
		finding.CertificateIssuer = cert.Issuer.String()
		finding.CertificateDNSNames = cert.DNSNames
		finding.CertificateNotBefore = cert.NotBefore.Format(time.RFC3339)
		finding.CertificateNotAfter = cert.NotAfter.Format(time.RFC3339)
		finding.CertificateSignatureAlgorithm = cert.SignatureAlgorithm.String()
		finding.CertificatePublicKeyAlgorithm = cert.PublicKeyAlgorithm.String()
		finding.CertificatePublicKeySize = &publicKeySize

		fmt.Println("\nCertificate extracted from PCAP!")
		fmt.Println("Subject:", finding.CertificateSubject)
		fmt.Println("Issuer:", finding.CertificateIssuer)
		fmt.Println("Public Key Algorithm:", finding.CertificatePublicKeyAlgorithm)
		fmt.Println("Public Key Size:", publicKeySize)

		return
	}
}

// inspectCertificate retrieves certificate metadata from the captured
// server endpoint. Certificate trust is checked independently.
func inspectCertificate(
	targetHost string,
	serverName string,
	port uint16,
) (*x509.Certificate, string, string, string, error) {
	fmt.Println("\nConnecting to server to inspect certificate metadata...")

	dialer := &net.Dialer{Timeout: 10 * time.Second}

	// This connection retrieves metadata only. It does not establish trust.
	conn, err := tls.DialWithDialer(
		dialer,
		"tcp",
		net.JoinHostPort(targetHost, fmt.Sprintf("%d", port)),
		&tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true,
		},
	)
	if err != nil {
		return nil, "", "not_checked", "", err
	}
	defer conn.Close()

	certificates := conn.ConnectionState().PeerCertificates
	if len(certificates) == 0 {
		return nil, "", "not_checked", "",
			fmt.Errorf("server did not provide a certificate")
	}

	cert := certificates[0]
	now := time.Now()

	validity := "valid"
	if now.Before(cert.NotBefore) {
		validity = "not_yet_valid"
	} else if now.After(cert.NotAfter) {
		validity = "expired"
	}

	fmt.Println("\nActive certificate metadata")
	fmt.Println("Subject:", cert.Subject)
	fmt.Println("Issuer:", cert.Issuer)
	fmt.Println("DNS Names (SANs):", cert.DNSNames)
	fmt.Println("Valid From:", cert.NotBefore)
	fmt.Println("Valid Until:", cert.NotAfter)
	fmt.Println("Certificate validity:", validity)
	fmt.Println("Signature Algorithm:", cert.SignatureAlgorithm)

	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		fmt.Println("Public Key: RSA")
		fmt.Println("Key Size:", key.N.BitLen(), "bits")
	case *ecdsa.PublicKey:
		fmt.Println("Public Key: ECDSA")
		fmt.Println("Key Size:", key.Curve.Params().BitSize, "bits")
	case ed25519.PublicKey:
		fmt.Println("Public Key: Ed25519")
		fmt.Println("Key Size:", len(key)*8, "bits")
	default:
		fmt.Printf("Public Key Algorithm: %T\n", cert.PublicKey)
	}

	roots, rootsErr := x509.SystemCertPool()
	if rootsErr != nil || roots == nil {
		reason := "system certificate root pool unavailable"
		if rootsErr != nil {
			reason += ": " + rootsErr.Error()
		}
		return cert, validity, "not_checked", reason, nil
	}

	intermediates := x509.NewCertPool()
	for _, intermediate := range certificates[1:] {
		intermediates.AddCert(intermediate)
	}

	_, verifyErr := cert.Verify(x509.VerifyOptions{
		DNSName:       serverName,
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
	})

	if verifyErr != nil {
		fmt.Println("Certificate trust verification: FAILED")
		fmt.Println("Verification reason:", verifyErr)
		return cert, validity, "failed", verifyErr.Error(), nil
	}

	fmt.Println("Certificate trust verification: VERIFIED")
	return cert, validity, "verified", "", nil
}

// attachActiveCertificateStatus records validity and trust independently.
func attachActiveCertificateStatus(
	stats *packetStats,
	hostWithPort string,
	validity string,
	verificationStatus string,
	verificationError string,
) {
	for i := len(stats.findings) - 1; i >= 0; i-- {
		finding := &stats.findings[i]
		if finding.Host == nil || *finding.Host != hostWithPort {
			continue
		}

		finding.CertificateMetadataSource = "active_inspection"
		finding.CertificateValidityStatus = validity
		finding.CertificateVerificationStatus = verificationStatus
		finding.CertificateVerificationError = verificationError
		return
	}
}

func writeTLSFindings(findings []TLSFinding) error {
	if findings == nil {
		findings = []TLSFinding{}
	}
	output := struct {
		Findings []TLSFinding `json:"findings"`
	}{
		Findings: findings,
	}

	data, err := json.MarshalIndent(output, "", "    ")
	if err != nil {
		return err
	}

	if err := os.WriteFile("tls-findings.json", data, 0644); err != nil {
		return err
	}

	fmt.Println("\nTLS findings saved to tls-findings.json")
	return nil
}
