package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type TLSFinding struct {
	Layer             string `json:"layer"`
	SrcIP             string `json:"src_ip"`
	DstIP             string `json:"dst_ip"`
	DstPort           uint16 `json:"dst_port"`
	Protocol          string `json:"protocol"`
	CipherSuite       string `json:"cipher_suite"`
	QuantumVulnerable bool   `json:"quantum_vulnerable"`
	Severity          string `json:"severity"`
}

var cipherSuiteNames = map[uint16]string{
	0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA",
	0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
	0x003c: "TLS_RSA_WITH_AES_128_CBC_SHA256",
	0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256",
	0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384",
	0xc013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	0xc014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	0x1301: "TLS_AES_128_GCM_SHA256",
	0x1302: "TLS_AES_256_GCM_SHA384",
	0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}

func tlsVersionName(ver uint16) string {
	switch ver {
	case 0x0300:
		return "SSLv3"
	case 0x0301:
		return "TLSv1.0"
	case 0x0302:
		return "TLSv1.1"
	case 0x0303:
		return "TLSv1.2"
	case 0x0304:
		return "TLSv1.3"
	default:
		return fmt.Sprintf("0x%04x", ver)
	}
}

func isQuantumVulnerable(cipher string) bool {
	// Classical RSA, ECDHE, DHE key exchanges are vulnerable to Shor's algorithm;
	// hybrid PQC suites (e.g., X25519+ML-KEM-768) are not.
	upper := strings.ToUpper(cipher)
	if strings.Contains(upper, "ML-KEM") || strings.Contains(upper, "KYBER") {
		return false
	}
	return strings.Contains(upper, "RSA") ||
		strings.Contains(upper, "ECDHE") ||
		strings.Contains(upper, "DHE") ||
		strings.HasPrefix(upper, "TLS_AES_") ||
		strings.HasPrefix(upper, "TLS_CHACHA20_")
}

func classifySeverity(protocol, cipher string) string {
	upper := strings.ToUpper(cipher)
	if protocol == "SSLv3" || protocol == "TLSv1.0" || protocol == "TLSv1.1" {
		return "CRITICAL"
	}
	if strings.Contains(upper, "TLS_RSA_") || strings.Contains(upper, "_CBC_") || strings.HasSuffix(upper, "_SHA") {
		return "CRITICAL"
	}
	if strings.Contains(upper, "ECDHE") {
		return "HIGH"
	}
	return "MEDIUM"
}

func parseServerHello(payload []byte) (string, string, bool) {
	// TLS Record Header (5 bytes): ContentType(1), Version(2), Length(2)
	// Handshake Header (4 bytes): HandshakeType(1), Length(3)
	if len(payload) < 44 {
		return "", "", false
	}
	// 0x16 = Handshake, 0x02 = ServerHello
	if payload[0] != 0x16 || payload[5] != 0x02 {
		return "", "", false
	}

	// ServerHello body starts at offset 9:
	// ServerVersion(2) at 9..11, Random(32) at 11..43, SessionIDLen(1) at 43
	serverVer := binary.BigEndian.Uint16(payload[9:11])
	sessionIDLen := int(payload[43])
	cipherOffset := 44 + sessionIDLen
	if len(payload) < cipherOffset+2 {
		return "", "", false
	}

	cipherID := binary.BigEndian.Uint16(payload[cipherOffset : cipherOffset+2])
	cipherName, ok := cipherSuiteNames[cipherID]
	if !ok {
		cipherName = fmt.Sprintf("TLS_UNKNOWN_0x%04X", cipherID)
	}

	return tlsVersionName(serverVer), cipherName, true
}

func main() {
	iface := flag.String("iface", "", "Network interface for live capture")
	pcapFile := flag.String("pcap", "", "Offline .pcap file path")
	outFile := flag.String("out", "tls_findings.json", "Output JSON file path")
	flag.Parse()

	var (
		handle *pcap.Handle
		err    error
	)

	if *pcapFile != "" {
		handle, err = pcap.OpenOffline(*pcapFile)
	} else if *iface != "" {
		handle, err = pcap.OpenLive(*iface, 65535, true, pcap.BlockForever)
	} else {
		log.Fatal("Provide either -pcap <file.pcap> or -iface <interface>")
	}
	if err != nil {
		log.Fatalf("Failed to open capture source: %v", err)
	}
	defer handle.Close()

	if err := handle.SetBPFFilter("tcp port 443"); err != nil {
		log.Fatalf("Failed to set BPF filter: %v", err)
	}

	var findings []TLSFinding
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	for packet := range packetSource.Packets() {
		netLayer := packet.NetworkLayer()
		tcpLayer := packet.Layer(layers.LayerTypeTCP)
		if netLayer == nil || tcpLayer == nil {
			continue
		}

		tcp, _ := tcpLayer.(*layers.TCP)
		protocol, cipherSuite, ok := parseServerHello(tcp.Payload)
		if !ok {
			continue
		}

		srcIP := netLayer.NetworkFlow().Src().String()
		dstIP := netLayer.NetworkFlow().Dst().String()
		qv := isQuantumVulnerable(cipherSuite)

		findings = append(findings, TLSFinding{
			Layer:             "NETWORK_TLS",
			SrcIP:             srcIP,
			DstIP:             dstIP,
			DstPort:           uint16(tcp.SrcPort),
			Protocol:          protocol,
			CipherSuite:       cipherSuite,
			QuantumVulnerable: qv,
			Severity:          classifySeverity(protocol, cipherSuite),
		})
	}

	data, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		log.Fatalf("Failed to marshal findings: %v", err)
	}
	if err := os.WriteFile(*outFile, data, 0644); err != nil {
		log.Fatalf("Failed to write %s: %v", *outFile, err)
	}
	fmt.Printf("Wrote %d TLS findings to %s\n", len(findings), *outFile)
}

