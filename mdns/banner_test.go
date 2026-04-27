package mdns

import (
	"strings"
	"testing"
)

func TestIsHTTPResponse(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{"HTTP/1.0 200", "HTTP/1.0 200 OK\r\nContent-Type: text/html", true},
		{"HTTP/1.1 404", "HTTP/1.1 404 Not Found", true},
		{"SMB response", "\xfeSMB...", false},
		{"SSH banner", "SSH-2.0-OpenSSH_8.0", false},
		{"SMTP banner", "220 mail.example.com ESMTP Postfix", false},
	}
	for _, tt := range tests {
		got := isHTTPResponse(tt.input)
		if got != tt.want {
			t.Errorf("isHTTPResponse(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}


func TestParseHTTPBanner_HTTPS(t *testing.T) {
	data := []byte("HTTP/1.1 301 Moved Permanently\r\nServer: nginx\r\nLocation: https://example.com/\r\n")
	s := parseHTTPBanner(data, 443, "host.local")
	if s.Name != "https" {
		t.Errorf("Name = %q, want https", s.Name)
	}
}

func TestParseQNAPBanner(t *testing.T) {
	data := []byte(`QNAPDICOVER accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214`)
	s := parseQNAPBanner(data, 5000, "slw-nas.local")
	if s.Name != "qdiscover" {
		t.Errorf("Name = %q, want qdiscover", s.Name)
	}
	expected := "accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214"
	if s.Extra != expected {
		t.Errorf("Extra = %q, want %q", s.Extra, expected)
	}
}

func TestParseQNAPBanner_Partial(t *testing.T) {
	data := []byte(`QNAPDICOVER accessType=http,accessPort=8080,model=TS-X64`)
	s := parseQNAPBanner(data, 5000, "host.local")
	if s.Extra == "" {
		t.Error("Extra should not be empty")
	}
	if !strings.Contains(s.Extra, "accessType=http") {
		t.Errorf("Extra should contain accessType=http, got %q", s.Extra)
	}
}

func TestParseAFPBanner(t *testing.T) {
	data := []byte(`AFP4.1  Xserve  uams_radius10,uams_paxctxt,uams_dhx2_pam,login plain,passwd over the wire,SSL required
`)
	s := parseAFPBanner(data, 548, "slw-nas.local")
	if s.Name != "afpovertcp" {
		t.Errorf("Name = %q, want afpovertcp", s.Name)
	}
	if !strings.Contains(s.Extra, "model=Xserve") {
		t.Errorf("Extra should contain model=Xserve, got %q", s.Extra)
	}
}

func TestParseSMBBanner(t *testing.T) {
	data := []byte(`SMB2.10 server="NAS" domain="WORKGROUP" platform=Unix
`)
	s := parseSMBBanner(data, 445, "slw-nas.local")
	if s.Name != "smb" {
		t.Errorf("Name = %q, want smb", s.Name)
	}
}

func TestParseGenericBanner_SMTP(t *testing.T) {
	data := []byte("220 mail.example.com ESMTP Postfix\r\n")
	s := parseGenericBanner(data, 25, "host.local")
	if s.Extra == "" {
		t.Error("Extra should not be empty for SMTP banner")
	}
}

func TestSMBNegotiateProbe(t *testing.T) {
	probe := SMBNegotiateProbe()
	if len(probe) == 0 {
		t.Error("SMBNegotiateProbe returned empty bytes")
	}
	// Should start with session message byte
	if probe[0] != 0x00 {
		t.Errorf("First byte = 0x%02x, want 0x00", probe[0])
	}
}

func TestIsHTTPPort(t *testing.T) {
	httpPorts := []int{80, 8080, 8000, 5000, 5001, 86, 443, 8443, 7000, 1900}
	nonHTTP := []int{22, 3306, 5432, 6379, 27017}
	for _, p := range httpPorts {
		if !isHTTPPort(p) {
			t.Errorf("isHTTPPort(%d) = false, want true", p)
		}
	}
	for _, p := range nonHTTP {
		if isHTTPPort(p) {
			t.Errorf("isHTTPPort(%d) = true, want false", p)
		}
	}
}

func TestParseQNAPResponse(t *testing.T) {
	data := []byte("QNAPDICOVER accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214")
	info := ParseQNAPResponse(data)
	if info.AccessType != "https" {
		t.Errorf("AccessType = %q, want https", info.AccessType)
	}
	if info.AccessPort != 86 {
		t.Errorf("AccessPort = %d, want 86", info.AccessPort)
	}
	if info.Model != "TS-X64" {
		t.Errorf("Model = %q, want TS-X64", info.Model)
	}
	if info.DisplayModel != "TS-464C" {
		t.Errorf("DisplayModel = %q, want TS-464C", info.DisplayModel)
	}
	if info.FirmwareVer != "5.2.9" {
		t.Errorf("FirmwareVer = %q, want 5.2.9", info.FirmwareVer)
	}
	if info.BuildNumber != "20260214" {
		t.Errorf("BuildNumber = %q, want 20260214", info.BuildNumber)
	}
}

func TestQNAPExtraFields(t *testing.T) {
	info := QNAPDeviceInfo{
		AccessType:   "https",
		AccessPort:   86,
		Model:        "TS-X64",
		DisplayModel: "TS-464C",
		FirmwareVer:  "5.2.9",
		BuildNumber:  "20260214",
	}
	got := QNAPExtraFields(info)
	expected := "accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214"
	if got != expected {
		t.Errorf("QNAPExtraFields() = %q, want %q", got, expected)
	}
}

func TestParseHTTPResponse(t *testing.T) {
	data := []byte("HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n\r\n<body>")
	resp := ParseHTTPResponse(data)
	if resp.StatusCode != 200 {
		t.Errorf("StatusCode = %d, want 200", resp.StatusCode)
	}
	if resp.Headers["server"] != "nginx" {
		t.Errorf("Headers[server] = %q, want nginx", resp.Headers["server"])
	}
}

func TestReadHTTPTitle(t *testing.T) {
	html := `<html><head><title>My NAS Dashboard</title></head><body></body></html>`
	title := ReadHTTPTitle(html)
	if title != "My NAS Dashboard" {
		t.Errorf("ReadHTTPTitle = %q, want 'My NAS Dashboard'", title)
	}
}

func TestReadHTTPTitle_NoTitle(t *testing.T) {
	html := `<html><body>No title here</body></html>`
	title := ReadHTTPTitle(html)
	if title != "" {
		t.Errorf("ReadHTTPTitle = %q, want empty string", title)
	}
}

func TestParseBanner_Empty(t *testing.T) {
	s := parseBanner(nil, 80, "host.local")
	if s.Port != 80 {
		t.Errorf("Port = %d, want 80", s.Port)
	}
}

func TestParseBanner_SSH(t *testing.T) {
	data := []byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n")
	s := parseBanner(data, 22, "host.local")
	if s.Name != "ssh" {
		t.Errorf("Name = %q, want ssh", s.Name)
	}
}

func TestExtractModelFromHTML(t *testing.T) {
	tests := []struct {
		name string
		html string
		want string
	}{
		{"model attr", `device="TS-X64"`, "TS-X64"},
		{"model tag", "model: QNAP-464C", "QNAP-464C"},
		{"no match", "just some text", ""},
	}
	for _, tt := range tests {
		got := ExtractModelFromHTML(tt.html)
		if got != tt.want {
			t.Errorf("ExtractModelFromHTML(%q) = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestParseSMBBannerStructured(t *testing.T) {
	data := []byte("SMB2.10 dialect on a Samba server")
	fields := ParseSMBBannerStructured(data)
	if fields["server_type"] != "Samba" {
		t.Errorf("server_type = %q, want Samba", fields["server_type"])
	}
}
