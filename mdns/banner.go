package mdns

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// BannerService is the banner detection result.
type BannerService struct {
	Name     string
	Port     int
	Path     string
	Extra    string
	Hostname string
}

// Patterns for banner recognition
var (
	// HTTP-like response patterns
	httpStatusRe = regexp.MustCompile(`(?i)^HTTP/[\d.]+\s+(\d+)\s*(.*)`)
	// QNAP QNAPDISCOVER response
	qnapRe             = regexp.MustCompile(`(?i)QNAPDICOVER|qdiscover|accessType|accessPort|model|fwVer|fwBuild|displayModel`)
	qnapAccessTypeRe   = regexp.MustCompile(`(?i)accessType=([^,\s]+)`)
	qnapAccessPortRe   = regexp.MustCompile(`(?i)accessPort=(\d+)`)
	qnapModelRe        = regexp.MustCompile(`(?i)\bmodel=([^,\s]+)`)
	qnapDisplayModelRe = regexp.MustCompile(`(?i)displayModel=([^,\s]+)`)
	qnapFwVerRe        = regexp.MustCompile(`(?i)fwVer=([^,\s]+)`)
	qnapFwBuildNumRe   = regexp.MustCompile(`(?i)fwBuildNum=(\d+)`)
	// Hostname patterns in HTTP headers
	hostnameRe = regexp.MustCompile(`(?i)^(?:Server|Host):\s*(.+)`)
	// Apple device patterns
	appleRAOPRe = regexp.MustCompile(`(?i)RAOP|CryptoCard|Apple-Spotlight`)
	afpRe       = regexp.MustCompile(`(?i)AFP|Netatalk|afpovertcp`)
	smbRe       = regexp.MustCompile(`(?i)SMB|Microsoft|Samba|smb|445`)
)

// DetectService detects the service type on a TCP connection and returns its banner.
func DetectService(conn net.Conn, port int, hostname string) BannerService {
	banner := grabBanner(conn, port, 3*time.Second)
	return parseBanner(banner, port, hostname)
}

func grabBanner(conn net.Conn, port int, timeout time.Duration) []byte {
	conn.SetReadDeadline(time.Now().Add(timeout))
	var probe []byte

	switch port {
	case 80, 8080, 8000, 5000, 5001, 86, 443, 8443:
		// HTTP probe
		probe = []byte("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
	case 445:
		// SMB negotiate protocol probe
		probe = SMBNegotiateProbe()
	case 548:
		// AFP probe
		probe = []byte("FPGetShareInfo")
	default:
		// Try HTTP first for common ports
		if isHTTPPort(port) {
			probe = []byte("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
		}
	}

	if len(probe) > 0 {
		conn.Write(probe)
	}

	// Read response
	buf := make([]byte, 8192)
	conn.SetReadDeadline(time.Now().Add(timeout))
	n, _ := conn.Read(buf)
	if n > 0 {
		return buf[:n]
	}
	return nil
}

// isHTTPPort returns true if the port commonly runs HTTP services.
func isHTTPPort(port int) bool {
	switch port {
	case 80, 8080, 8000, 5000, 5001, 86, 443, 8443, 7000, 7001, 9000, 9001, 9090, 10008, 1900:
		return true
	default:
		return false
	}
}

// SMBNegotiateProbe returns the SMB negotiate protocol request bytes.
func SMBNegotiateProbe() []byte {
	// SMB negotiate protocol request (NT LM 0.12)
	// NetBIOS Session Service
	var buf bytes.Buffer
	// Session message header
	buf.WriteByte(0x00) // message type: session message
	// Length (4 bytes, big-endian)
	buf.Write([]byte{0x00, 0x00, 0x00, 0x4f}) // 79 bytes

	// SMB Header (32 bytes)
	buf.WriteString(`FF SMB`)                 // Start: 0xFF, 'SMB'
	buf.Write([]byte{0x00})                   // NULL
	buf.Write([]byte{0x00})                   // Tree ID = 0 (no tree)
	buf.Write([]byte{0x00, 0x00, 0x00, 0x00}) // Process ID
	buf.Write([]byte{0x00, 0x00})             // User ID = 0
	buf.Write([]byte{0x00, 0x00})             // Multiplex ID = 0

	// SMB Negotiate Protocol Request (0x72)
	buf.WriteByte(0x72)
	buf.Write([]byte{0x00, 0x00, 0x00}) // word count = 0

	// Byte count = 12
	buf.Write([]byte{0x0c, 0x00})
	// Dialects
	buf.WriteString(`NT LM 0.12`)
	buf.WriteByte(0x00)
	// Padding to match declared length
	remaining := 79 - buf.Len()
	if remaining > 0 {
		buf.Write(bytes.Repeat([]byte{0x00}, remaining))
	}
	return buf.Bytes()
}

// parseBanner parses raw bytes into a structured BannerService.
func parseBanner(data []byte, port int, hostname string) BannerService {
	if len(data) == 0 {
		return BannerService{Port: port}
	}
	text := string(data)

	switch {
	case isHTTPResponse(text):
		return parseHTTPBanner(data, port, hostname)

	case qnapRe.Match(data):
		return parseQNAPBanner(data, port, hostname)

	case bytes.Contains(data, []byte("AFP")) || bytes.Contains(data, []byte("FPGet")):
		return parseAFPBanner(data, port, hostname)

	case bytes.Contains(data, []byte("SMB")) || bytes.Contains(data, []byte("NT LM")) || bytes.Contains(data, []byte("Microsoft")) || bytes.Contains(data, []byte("\xfeSMB")):
		return parseSMBBanner(data, port, hostname)

	case bytes.Contains(data, []byte("SSH-")):
		return parseSSHBanner(data, port, hostname)

	case bytes.Contains(data, []byte("220")) && !isHTTPResponse(text):
		// SMTP/FTP/other banner
		return parseGenericBanner(data, port, hostname)
	}

	return BannerService{Port: port, Name: "unknown", Hostname: hostname}
}

// isHTTPResponse checks if the data looks like an HTTP response.
func isHTTPResponse(text string) bool {
	if strings.HasPrefix(text, "HTTP/") {
		return true
	}
	return false
}

// parseHTTPBanner parses HTTP response for title, server, path.
func parseHTTPBanner(data []byte, port int, hostname string) BannerService {
	s := BannerService{Port: port, Name: "http", Hostname: hostname}
	reader := bytes.NewReader(data)
	tp := textproto.NewReader(bufio.NewReader(reader))

	// Read status line
	line, _ := tp.ReadLine()
	if httpStatusRe.MatchString(line) {
		s.Name = "http"
		if strings.Contains(strings.ToLower(line), "https") || port == 443 || port == 8443 || port == 5001 {
			s.Name = "https"
		}
	}

	// Read headers
	path := ""
	extra := ""
	for {
		line, err := tp.ReadLine()
		if err != nil || line == "" {
			break
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "server:") {
			server := strings.TrimSpace(strings.TrimPrefix(line, "Server:"))
			if server != "" {
				if extra != "" {
					extra += ","
				}
				extra += "server=" + server
			}
		}
		if strings.HasPrefix(lower, "location:") {
			loc := strings.TrimSpace(strings.TrimPrefix(line, "Location:"))
			if strings.HasPrefix(loc, "https://") || strings.HasPrefix(loc, "http://") {
				if idx := strings.IndexAny(loc, "/"); idx > 0 {
					path = loc[idx:]
				}
			}
		}
		if strings.HasPrefix(lower, "host:") {
			h := strings.TrimSpace(strings.TrimPrefix(line, "Host:"))
			if h != "" {
				if idx := strings.Index(h, "/"); idx > 0 {
					path = h[idx:]
				}
			}
		}
	}

	if path == "" {
		path = "/"
	}
	if extra != "" {
		s.Extra = extra
	}
	s.Path = path
	return s
}

// parseQNAPBanner parses QNAP-specific service banners.
func parseQNAPBanner(data []byte, port int, hostname string) BannerService {
	s := BannerService{Port: port, Name: "qdiscover", Hostname: hostname}
	text := string(data)

	var fields []string
	if m := qnapAccessTypeRe.FindStringSubmatch(text); len(m) > 1 {
		fields = append(fields, "accessType="+m[1])
	}
	if m := qnapAccessPortRe.FindStringSubmatch(text); len(m) > 1 {
		fields = append(fields, "accessPort="+m[1])
	}
	if m := qnapModelRe.FindStringSubmatch(text); len(m) > 1 {
		fields = append(fields, "model="+m[1])
	}
	if m := qnapDisplayModelRe.FindStringSubmatch(text); len(m) > 1 {
		fields = append(fields, "displayModel="+m[1])
	}
	if m := qnapFwVerRe.FindStringSubmatch(text); len(m) > 1 {
		fields = append(fields, "fwVer="+m[1])
	}
	if m := qnapFwBuildNumRe.FindStringSubmatch(text); len(m) > 1 {
		fields = append(fields, "fwBuildNum="+m[1])
	}

	if len(fields) > 0 {
		s.Extra = strings.Join(fields, ",")
	}
	return s
}

// parseAFPBanner parses Apple Filing Protocol banners.
func parseAFPBanner(data []byte, port int, hostname string) BannerService {
	s := BannerService{Port: port, Name: "afpovertcp", Hostname: hostname}
	text := string(data)

	// Try to extract model info from AFP response
	if strings.Contains(text, "Xserve") {
		s.Extra = "model=Xserve"
	}
	return s
}

// parseSMBBanner parses SMB protocol banners.
func parseSMBBanner(data []byte, port int, hostname string) BannerService {
	s := BannerService{Port: port, Name: "smb", Hostname: hostname}
	text := string(data)

	// Try to extract server info from SMB response
	if strings.Contains(text, "Samba") {
		s.Extra = "server=Samba"
	}
	if strings.Contains(text, "Windows") {
		s.Extra = "server=Windows"
	}
	return s
}

// parseSSHBanner parses SSH banners.
func parseSSHBanner(data []byte, port int, hostname string) BannerService {
	s := BannerService{Port: port, Name: "ssh", Hostname: hostname}
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "SSH-") {
			s.Extra = strings.TrimSpace(line)
			break
		}
	}
	return s
}

// parseGenericBanner handles non-HTTP TCP banners (SMTP, FTP, etc).
func parseGenericBanner(data []byte, port int, hostname string) BannerService {
	s := BannerService{Port: port, Hostname: hostname}
	lines := strings.SplitN(string(data), "\n", 5)
	if len(lines) > 0 {
		banner := strings.TrimSpace(lines[0])
		// Try to extract service name from banner
		parts := strings.Fields(banner)
		if len(parts) >= 2 {
			// Common: "220-... FTP", "220 ...", "220 ESMTP"
			for _, part := range parts[1:] {
				upper := strings.ToUpper(part)
				if upper == "FTP" || upper == "SMTP" || upper == "ESMTP" || upper == "SSH" {
					s.Name = strings.ToLower(part)
					break
				}
			}
		}
		if s.Name == "" {
			s.Name = "tcp"
		}
		s.Extra = banner
	}
	return s
}

// ReadUntil reads from conn until deadline, prefix match, or separator.
func readUntil(conn net.Conn, prefix []byte, sep byte, timeout time.Duration) ([]byte, error) {
	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 1024)
	for {
		conn.SetReadDeadline(time.Now().Add(timeout))
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if len(prefix) > 0 && bytes.Contains(buf, prefix) {
				return buf, nil
			}
			if sep != 0 && bytes.Contains(buf, []byte{sep}) {
				return buf, nil
			}
		}
		if err != nil {
			if err == io.EOF {
				return buf, nil
			}
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return buf, nil
			}
			return buf, err
		}
		if len(buf) > 65536 {
			break
		}
	}
	return buf, nil
}

// sendHTTPRequest sends an HTTP GET request and returns the response.
func sendHTTPRequest(conn net.Conn, host string, path string, timeout time.Duration) ([]byte, error) {
	req := fmt.Sprintf("GET %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: mdnsscan/1.0\r\nConnection: close\r\n\r\n", path, host)
	_, err := conn.Write([]byte(req))
	if err != nil {
		return nil, err
	}
	return readUntil(conn, nil, 0, timeout)
}

// detectService is a wrapper that bridges scanner.go to banner.go.
func detectService(conn net.Conn, port int, hostname string) Service {
	b := DetectService(conn, port, hostname)
	svc := Service{
		Name:     b.Name,
		Port:     b.Port,
		Hostname: b.Hostname,
		Path:     b.Path,
		Extra:    b.Extra,
	}
	// Classify based on port and detected name
	if svc.Name == "" || svc.Name == "unknown" || svc.Name == "tcp" {
		svcType := ClassifyService(port, b.Extra)
		if svcType != ServiceUnknown {
			svc.Name = svcType.String()
		} else {
			// Fallback: use port-based name
			switch port {
			case 9:
				svc.Name = "workstation"
			case 445:
				svc.Name = "smb"
			case 548:
				svc.Name = "afpovertcp"
			default:
				svc.Name = "http"
			}
		}
	}
	return svc
}

// ReadHTTPResponseBody attempts to read the body of an HTTP response.
func ReadHTTPResponseBody(conn net.Conn, timeout time.Duration) string {
	conn.SetReadDeadline(time.Now().Add(timeout))
	data, _ := io.ReadAll(conn)
	return string(data)
}

// ExtractModelFromHTML tries to find device model strings in HTML content.
func ExtractModelFromHTML(html string) string {
	// Look for common device model patterns
	modelRe := regexp.MustCompile(`(?i)(?:model|device)["\s:=]+([A-Z0-9\-]+)`)
	if m := modelRe.FindStringSubmatch(html); len(m) > 1 {
		return m[1]
	}
	return ""
}

// QNAPDeviceInfo holds parsed QNAP-specific device information.
type QNAPDeviceInfo struct {
	AccessType   string
	AccessPort   int
	Model        string
	DisplayModel string
	FirmwareVer  string
	BuildNumber  string
}

// ParseQNAPResponse parses a QNAP qdiscover response for device info.
func ParseQNAPResponse(data []byte) QNAPDeviceInfo {
	var info QNAPDeviceInfo
	text := string(data)
	if m := qnapAccessTypeRe.FindStringSubmatch(text); len(m) > 1 {
		info.AccessType = m[1]
	}
	if m := qnapAccessPortRe.FindStringSubmatch(text); len(m) > 1 {
		info.AccessPort, _ = strconv.Atoi(m[1])
	}
	if m := qnapModelRe.FindStringSubmatch(text); len(m) > 1 {
		info.Model = m[1]
	}
	if m := qnapDisplayModelRe.FindStringSubmatch(text); len(m) > 1 {
		info.DisplayModel = m[1]
	}
	if m := qnapFwVerRe.FindStringSubmatch(text); len(m) > 1 {
		info.FirmwareVer = m[1]
	}
	if m := qnapFwBuildNumRe.FindStringSubmatch(text); len(m) > 1 {
		info.BuildNumber = m[1]
	}
	return info
}

// QNAPExtraFields formats QNAP info into the expected output string.
func QNAPExtraFields(info QNAPDeviceInfo) string {
	var parts []string
	if info.AccessType != "" {
		parts = append(parts, "accessType="+info.AccessType)
	}
	if info.AccessPort > 0 {
		parts = append(parts, fmt.Sprintf("accessPort=%d", info.AccessPort))
	}
	if info.Model != "" {
		parts = append(parts, "model="+info.Model)
	}
	if info.DisplayModel != "" {
		parts = append(parts, "displayModel="+info.DisplayModel)
	}
	if info.FirmwareVer != "" {
		parts = append(parts, "fwVer="+info.FirmwareVer)
	}
	if info.BuildNumber != "" {
		parts = append(parts, "fwBuildNum="+info.BuildNumber)
	}
	return strings.Join(parts, ",")
}

// ParseSMBBannerStructured parses SMB data and returns structured fields.
func ParseSMBBannerStructured(data []byte) map[string]string {
	fields := make(map[string]string)
	text := string(data)
	lower := strings.ToLower(text)
	if strings.Contains(lower, "samba") {
		fields["server_type"] = "Samba"
	}
	if strings.Contains(lower, "windows") {
		fields["server_type"] = "Windows"
	}
	// SMB dialect detection
	dialectRe := regexp.MustCompile(`(?i)(SMB\s?[\d.]+|NT\s?LM\s?0\.12)`)
	if m := dialectRe.FindString(text); m != "" {
		fields["dialect"] = strings.TrimSpace(m)
	}
	return fields
}

// WriteHTTPProbe writes a minimal HTTP probe to the connection.
func WriteHTTPProbe(conn net.Conn, path string, host string) error {
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: mdnsscan/1.0\r\nAccept: */*\r\n\r\n", path, host)
	_, err := conn.Write([]byte(req))
	return err
}

// HTTPResponse holds parsed HTTP response fields.
type HTTPResponse struct {
	StatusCode int
	StatusText string
	Headers    map[string]string
	Body       string
}

// ReadHTTPTitle extracts the <title> tag from HTTP body.
func ReadHTTPTitle(body string) string {
	titleRe := regexp.MustCompile(`(?i)<title[^>]*>([^<]+)</title>`)
	if m := titleRe.FindStringSubmatch(body); len(m) > 1 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// ParseHTTPResponse parses an HTTP/1.x response from raw bytes.
func ParseHTTPResponse(data []byte) *HTTPResponse {
	resp := &HTTPResponse{Headers: make(map[string]string)}
	lines := strings.Split(string(data), "\r\n")
	if len(lines) == 0 {
		lines = strings.Split(string(data), "\n")
	}
	if len(lines) == 0 {
		return resp
	}
	// Status line
	if httpStatusRe.MatchString(lines[0]) {
		parts := strings.SplitN(lines[0], " ", 3)
		if len(parts) >= 2 {
			if code, err := strconv.Atoi(parts[1]); err == nil {
				resp.StatusCode = code
			}
			if len(parts) >= 3 {
				resp.StatusText = parts[2]
			}
		}
	}
	// Headers
	bodyStart := 0
	for i, line := range lines[1:] {
		if line == "" || line == "\r\n" {
			bodyStart = i + 2
			break
		}
		if idx := strings.IndexByte(line, ':'); idx > 0 {
			key := strings.TrimSpace(line[:idx])
			value := strings.TrimSpace(line[idx+1:])
			resp.Headers[strings.ToLower(key)] = value
		}
	}
	// Body
	if bodyStart < len(lines) {
		resp.Body = strings.Join(lines[bodyStart:], "\n")
	}
	return resp
}
