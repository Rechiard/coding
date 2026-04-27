package mdns

import (
	"testing"
)

func TestClassifyService(t *testing.T) {
	tests := []struct {
		port    int
		dnsName string
		want    ServiceType
	}{
		{9, "workstation", ServiceWorkstation},
		{80, "http", ServiceHTTP},
		{443, "_https._tcp", ServiceHTTPS},
		{445, "_smb._tcp", ServiceSMB},
		{548, "_afp._tcp", ServiceAFP},
		{22, "_ssh._tcp", ServiceSSH},
		{1883, "_mqtt._tcp", ServiceMQTT},
		{5000, "_qdiscover._tcp", ServiceQnapDiscover},
		{5000, "_device-info._tcp", ServiceDeviceInfo},
		{7000, "_airplay._tcp", ServiceAirPlay},
		{631, "_printer._tcp", ServicePrinter},
		{2049, "_nfs._tcp", ServiceNFS},
		{0, "", ServiceUnknown},
		{9999, "unknown", ServiceUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.dnsName, func(t *testing.T) {
			got := ClassifyService(tt.port, tt.dnsName)
			if got != tt.want {
				t.Errorf("ClassifyService(%d, %q) = %v, want %v", tt.port, tt.dnsName, got, tt.want)
			}
		})
	}
}

func TestParseTXT(t *testing.T) {
	tests := []struct {
		name  string
		txt   []string
		wantK string
		wantV string
	}{
		{`simple "key=value"`, []string{`key=value`}, "key", "value"},
		{`multi-key`, []string{`accessType=https`, `model=TS-X64`}, "model", "TS-X64"},
		{`empty value`, []string{`flag`}, "flag", ""},
		{`empty list`, []string{}, "", ""},
		{`quoted value`, []string{`"name=value"`}, "name", "value"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ParseTXT(tt.txt)
			if tt.wantK != "" {
				if v, ok := got[tt.wantK]; !ok || v != tt.wantV {
					t.Errorf("ParseTXT(%v)[%q] = %q, want %q", tt.txt, tt.wantK, v, tt.wantV)
				}
			}
		})
	}
}

func TestFormatTXTFields(t *testing.T) {
	tests := []struct {
		name   string
		fields map[string]string
		want   string
	}{
		{
			name:   "qnap fields",
			fields: map[string]string{"accessType": "https", "accessPort": "86", "model": "TS-X64", "displayModel": "TS-464C", "fwVer": "5.2.9", "fwBuildNum": "20260214"},
			want:   "model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214,accessType=https,accessPort=86",
		},
		{
			name:   "empty",
			fields: map[string]string{},
			want:   "",
		},
		{
			name:   "single field",
			fields: map[string]string{"model": "Xserve"},
			want:   "model=Xserve",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FormatTXTFields(tt.fields)
			if got != tt.want {
				t.Errorf("FormatTXTFields() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestServiceKey(t *testing.T) {
	tests := []struct {
		port  int
		proto string
		want  string
	}{
		{9, "tcp", "9/tcp"},
		{5353, "udp", "5353/udp"},
		{80, "TCP", "80/tcp"},
	}
	for _, tt := range tests {
		got := ServiceKey(tt.port, tt.proto)
		if got != tt.want {
			t.Errorf("ServiceKey(%d, %q) = %q, want %q", tt.port, tt.proto, got, tt.want)
		}
	}
}

func TestDedupStrings(t *testing.T) {
	tests := []struct {
		name  string
		input []string
		want  []string
	}{
		{"no dupes", []string{"a", "b", "c"}, []string{"a", "b", "c"}},
		{"with dupes", []string{"a", "b", "a", "c", "b"}, []string{"a", "b", "c"}},
		{"empty", []string{}, []string{}},
		{"all same", []string{"x", "x", "x"}, []string{"x"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := DedupStrings(tt.input)
			if len(got) != len(tt.want) {
				t.Errorf("DedupStrings(%v) = %v, want %v", tt.input, got, tt.want)
				return
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("DedupStrings(%v)[%d] = %q, want %q", tt.input, i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestExpandHostname(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"slw-nas", "slw-nas.local"},
		{"slw-nas.local", "slw-nas.local"},
		{"slw-nas.local.", "slw-nas.local"},
		{"", "unknown.local"},
		{"host-192-168-1-1", "host-192-168-1-1.local"},
	}
	for _, tt := range tests {
		got := ExpandHostname(tt.input)
		if got != tt.want {
			t.Errorf("ExpandHostname(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestServiceMerge(t *testing.T) {
	s := &Service{
		Name:     "old-name",
		Port:     9,
		Hostname: "old.local",
		MAC:      "00:11:22:33:44:55",
		TTL:      60,
		Extra:    "old=extra",
	}
	other := Service{
		Name:     "new-name",
		Port:     80,
		Hostname: "new.local",
		MAC:      "66:77:88:99:aa:bb",
		IPv4:     "192.168.1.1",
		TTL:      120,
		Extra:    "new=extra",
		Path:     "/",
	}
	s.Merge(other)

	if s.Name != "new-name" {
		t.Errorf("Merge: Name = %q, want new-name", s.Name)
	}
	if s.MAC != "66:77:88:99:aa:bb" {
		t.Errorf("Merge: MAC = %q, want 66:77:88:99:aa:bb", s.MAC)
	}
	if s.IPv4 != "192.168.1.1" {
		t.Errorf("Merge: IPv4 = %q, want 192.168.1.1", s.IPv4)
	}
	if s.TTL != 120 {
		t.Errorf("Merge: TTL = %d, want 120", s.TTL)
	}
	if s.Extra != "old=extra" { // Extra should not be overwritten when existing is non-empty
		t.Errorf("Merge: Extra = %q, want old=extra", s.Extra)
	}
	if s.Path != "/" {
		t.Errorf("Merge: Path = %q, want /", s.Path)
	}
}

func TestResolveHostnameTTL(t *testing.T) {
	h, ttl := ResolveHostnameTTL("slw-nas.local")
	if h != "slw-nas.local" {
		t.Errorf("ResolveHostnameTTL got host=%q, want slw-nas.local", h)
	}
	if ttl != 120 {
		t.Errorf("ResolveHostnameTTL got ttl=%d, want 120 (default)", ttl)
	}

	h2, _ := ResolveHostnameTTL("")
	if h2 != "unknown" {
		t.Errorf("ResolveHostnameTTL empty got host=%q, want unknown", h2)
	}
}
