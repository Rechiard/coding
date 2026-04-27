package mdns

import (
	"fmt"
	"net"
	"strings"
	"time"
)

// Service represents a discovered mDNS service on a host.
type Service struct {
	Name     string // Service name from DNS SRV (e.g. "workstation", "http", "smb")
	Port     int    // TCP port
	Hostname string // FQDN from DNS SRV (e.g. "slw-nas.local")
	MAC      string // MAC address if resolved via ARP/NDP
	IPv4     string // IPv4 address
	IPv6     string // IPv6 link-local address
	TTL      uint32 // DNS TTL in seconds
	Extra    string // Additional parsed fields (e.g. accessType=...,model=...)
	Path     string // HTTP path if discovered (e.g. "/")
	Proto    string // Protocol from service name (usually "_tcp")
}

// Device represents a host discovered via mDNS.
type Device struct {
	Addr     string             // IP address
	Services map[string]Service // ServiceName -> Service (key is port/proto, e.g. "9/tcp")
	PTRs     []string           // All PTR record values seen for this device
}

// ServiceType classifies the TCP service running on a port.
// Used to set a human-readable service name for banner output.
type ServiceType int

const (
	ServiceUnknown ServiceType = iota
	ServiceWorkstation
	ServiceHTTP
	ServiceHTTPS
	ServiceSMB
	ServiceAFP
	ServiceNFS
	ServiceSFTP
	ServiceRDP
	ServiceSSH
	ServiceMQTT
	ServiceQnapDiscover
	ServiceDeviceInfo
	ServiceAirPlay
	ServicePrinter
	ServiceRAOP
	ServiceHomeSharing
)

var serviceTypeNames = map[ServiceType]string{
	ServiceUnknown:      "",
	ServiceWorkstation:  "workstation",
	ServiceHTTP:         "http",
	ServiceHTTPS:        "https",
	ServiceSMB:          "smb",
	ServiceAFP:          "afpovertcp",
	ServiceNFS:          "nfs",
	ServiceSFTP:         "sftp",
	ServiceRDP:          "rdp",
	ServiceSSH:          "ssh",
	ServiceMQTT:         "mqtt",
	ServiceQnapDiscover: "qdiscover",
	ServiceDeviceInfo:   "device-info",
	ServiceAirPlay:      "airplay",
	ServicePrinter:      "printer",
	ServiceRAOP:         "raop",
	ServiceHomeSharing:  "home-sharing",
}

// String returns the human-readable service name.
func (st ServiceType) String() string {
	if name, ok := serviceTypeNames[st]; ok {
		return name
	}
	return ""
}

// ClassifyService returns the service type based on port and DNS service name.
func ClassifyService(port int, dnsName string) ServiceType {
	dn := strings.ToLower(dnsName)
	switch {
	case strings.Contains(dn, "workstation"):
		return ServiceWorkstation
	case strings.Contains(dn, "_http") || strings.Contains(dn, "http"):
		if port == 443 || strings.Contains(dn, "https") {
			return ServiceHTTPS
		}
		return ServiceHTTP
	case strings.Contains(dn, "_smb") || strings.Contains(dn, "microsoft-ds") || port == 445:
		return ServiceSMB
	case strings.Contains(dn, "_afp") || strings.Contains(dn, "afp") || port == 548:
		return ServiceAFP
	case strings.Contains(dn, "_nfs") || port == 2049:
		return ServiceNFS
	case strings.Contains(dn, "_sftp") || strings.Contains(dn, "sftp"):
		return ServiceSFTP
	case strings.Contains(dn, "_rdp") || port == 3389:
		return ServiceRDP
	case strings.Contains(dn, "_ssh") || port == 22:
		return ServiceSSH
	case strings.Contains(dn, "_mqtt") || port == 1883:
		return ServiceMQTT
	case strings.Contains(dn, "_qdiscover") || strings.Contains(dn, "qdiscover"):
		return ServiceQnapDiscover
	case strings.Contains(dn, "_device-info") || strings.Contains(dn, "device-info"):
		return ServiceDeviceInfo
	case strings.Contains(dn, "_airplay") || port == 7000:
		return ServiceAirPlay
	case strings.Contains(dn, "_printer") || strings.Contains(dn, "_ipp") || port == 631:
		return ServicePrinter
	case strings.Contains(dn, "_raop") || strings.Contains(dn, "raop") || port == 5000:
		return ServiceRAOP
	case strings.Contains(dn, "_home-sharing"):
		return ServiceHomeSharing
	default:
		return ServiceUnknown
	}
}

// ResolveHostnameTTL extracts hostname and TTL from a DNS name string.
// Falls back gracefully when DNS data is incomplete.
func ResolveHostnameTTL(name string) (hostname string, ttl uint32) {
	hostname = strings.TrimSuffix(name, ".")
	if hostname == "" {
		hostname = "unknown"
	}
	// Default TTL when not provided by mDNS (120s is standard mDNS cache TTL)
	ttl = 120
	return
}

// ParseTXT parses a DNS TXT record into key=value pairs.
// Handles both single-string and multi-string TXT formats.
func ParseTXT(txt []string) map[string]string {
	result := make(map[string]string)
	for _, entry := range txt {
		entry = strings.Trim(entry, "\" ")
		if entry == "" {
			continue
		}
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) == 2 {
			result[parts[0]] = parts[1]
		} else {
			result[entry] = ""
		}
	}
	return result
}

// FormatTXTFields formats TXT key=value pairs into a comma-separated string
// matching the expected output format (e.g. "accessType=https,accessPort=86,model=TS-X64").
func FormatTXTFields(fields map[string]string) string {
	if len(fields) == 0 {
		return ""
	}
	var parts []string
	for k, v := range fields {
		if v != "" {
			parts = append(parts, fmt.Sprintf("%s=%s", k, v))
		}
	}
	return strings.Join(parts, ",")
}

// MergeService merges two Service records, preferring non-empty values.
func (s *Service) Merge(other Service) {
	if other.Name != "" {
		s.Name = other.Name
	}
	if other.Port != 0 {
		s.Port = other.Port
	}
	if other.Hostname != "" {
		s.Hostname = other.Hostname
	}
	if other.MAC != "" {
		s.MAC = other.MAC
	}
	if other.IPv4 != "" {
		s.IPv4 = other.IPv4
	}
	if other.IPv6 == "" {
		s.IPv6 = other.IPv6
	}
	if other.TTL > s.TTL {
		s.TTL = other.TTL
	}
	if other.Extra != "" && s.Extra == "" {
		s.Extra = other.Extra
	}
	if other.Path != "" && s.Path == "" {
		s.Path = other.Path
	}
}

// ExpandHostname expands a partial hostname to full FQDN if needed.
// E.g. "slw-nas" -> "slw-nas.local"
func ExpandHostname(hostname string) string {
	hostname = strings.TrimSuffix(hostname, ".")
	if hostname == "" {
		return "unknown.local"
	}
	if !strings.HasSuffix(hostname, ".local") {
		hostname = hostname + ".local"
	}
	return hostname
}

// IsLocalNetwork checks if an IP address is on a local/private network.
// Used for safety checks and scope validation.
func IsLocalNetwork(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	// mDNS only works on local networks, but we check anyway
	privateBlocks := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16", // link-local
		"224.0.0.0/4",    // multicast
		"::1/128",        // loopback
		"fe80::/10",      // link-local IPv6
		"ff00::/8",       // multicast IPv6
	}
	for _, block := range privateBlocks {
		_, cidr, _ := net.ParseCIDR(block)
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// Human-friendly service key for map indexing: "port/proto"
func ServiceKey(port int, proto string) string {
	return fmt.Sprintf("%d/%s", port, strings.ToLower(proto))
}

// DedupStrings removes duplicate strings while preserving order.
func DedupStrings(list []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, s := range list {
		if !seen[s] {
			seen[s] = true
			result = append(result, s)
		}
	}
	return result
}

// Exists returns true if the given duration is positive.
func PositiveDuration(d time.Duration) bool {
	return d > 0
}
