package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: go run main.go <pcap-file>")
		return
	}

	file, err := os.Open(os.Args[1])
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

	totalPackets := 0
	tcpPackets := 0
	tcpDataPackets := 0
	tlsRecords := 0
	handshakeRecords := 0

	for {
		data, _, err := reader.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			fmt.Println("Error reading packet:", err)
			return
		}

		totalPackets++

		packet := gopacket.NewPacket(data, reader.LinkType(), gopacket.Default)
		tcpLayer := packet.Layer(layers.LayerTypeTCP)

		if tcpLayer == nil {
			continue
		}

		tcpPackets++
		tcp := tcpLayer.(*layers.TCP)
		payload := tcp.LayerPayload()

		if len(payload) > 0 {
			tcpDataPackets++
		}

		// Check for a TLS record header.
		if len(payload) < 5 {
			continue
		}

		contentType := payload[0]
		version := binary.BigEndian.Uint16(payload[1:3])
		recordLength := binary.BigEndian.Uint16(payload[3:5])

		validType := contentType >= 20 && contentType <= 23
		validVersion := version >= 0x0301 && version <= 0x0304
		validLength := int(recordLength) <= len(payload)-5

		if validType && validVersion && validLength {
			tlsRecords++

			if contentType == 22 {
				handshakeRecords++
			}
		}
	}

	fmt.Println("PCAP Analysis Complete")
	fmt.Println("File:", os.Args[1])
	fmt.Println("Total packets:", totalPackets)
	fmt.Println("TCP packets:", tcpPackets)
	fmt.Println("TCP packets containing data:", tcpDataPackets)
	fmt.Println("TLS records detected:", tlsRecords)
	fmt.Println("TLS handshake records:", handshakeRecords)
}
