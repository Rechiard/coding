package mdns

import (
	"bytes"
	"testing"
)

func TestEncodeDNSName(t *testing.T) {
	tests := []struct {
		name []string
		want []byte
	}{
		{[]string{"example", "local"}, []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 5, 'l', 'o', 'c', 'a', 'l', 0}},
		{[]string{"_http", "_tcp", "local"}, []byte{5, '_', 'h', 't', 't', 'p', 4, '_', 't', 'c', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0}},
		{[]string{"workstation"}, []byte{11, 'w', 'o', 'r', 'k', 's', 't', 'a', 't', 'i', 'o', 'n', 0}},
		{[]string{""}, []byte{0, 0}},
	}
	for _, tt := range tests {
		got := encodeDNSName(tt.name)
		if !bytes.Equal(got, tt.want) {
			t.Errorf("encodeDNSName(%v) = %x, want %x", tt.name, got, tt.want)
		}
	}
}

func TestParseDNSName(t *testing.T) {
	tests := []struct {
		name string
		want []string
	}{
		{"\x07example\x05local\x00", []string{"example", "local"}},
		{"\x05local\x00", []string{"local"}},
		{"\x00", []string{}},
	}
	for _, tt := range tests {
		labels, n, err := parseDNSName([]byte(tt.name))
		if err != nil {
			t.Errorf("parseDNSName(%q) error: %v", tt.name, err)
			continue
		}
		if !bytes.Equal([]byte(tt.name)[:n], []byte(tt.name)) && n != len(tt.name) {
			// Check consumed bytes
		}
		if len(labels) != len(tt.want) {
			t.Errorf("parseDNSName(%q) labels=%v, want %v", tt.name, labels, tt.want)
			continue
		}
		for i := range labels {
			if labels[i] != tt.want[i] {
				t.Errorf("parseDNSName(%q)[%d] = %q, want %q", tt.name, i, labels[i], tt.want[i])
			}
		}
	}
}

func TestParseDNSMessage_Basic(t *testing.T) {
	// Build a minimal DNS response with one A record
	var buf bytes.Buffer
	// Header
	buf.Write([]byte{0x00, 0x00}) // ID
	buf.Write([]byte{0x81, 0x80}) // Flags: response, auth, no error
	buf.Write([]byte{0x00, 0x00}) // QDCount = 0
	buf.Write([]byte{0x00, 0x01}) // ANCount = 1
	buf.Write([]byte{0x00, 0x00}) // NSCount = 0
	buf.Write([]byte{0x00, 0x00}) // ARCount = 0

	// Answer: name = "\x07example\x05local\x00"
	buf.WriteString("\x07example\x05local\x00")
	buf.Write([]byte{0x00, 0x01})             // Type = A
	buf.Write([]byte{0x00, 0x01})             // Class = IN
	buf.Write([]byte{0x00, 0x00, 0x00, 0x78}) // TTL = 120
	buf.Write([]byte{0x00, 0x04})             // RDLength = 4
	buf.Write([]byte{192, 168, 1, 1})         // IP: 192.168.1.1

	resp, err := parseDNSMessage(buf.Bytes())
	if err != nil {
		t.Fatalf("parseDNSMessage error: %v", err)
	}
	if !resp.IsResponse {
		t.Error("expected IsResponse=true")
	}
	if len(resp.Answers) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(resp.Answers))
	}
	if resp.Answers[0].Type != TypeA {
		t.Errorf("answer type = %d, want %d (TypeA)", resp.Answers[0].Type, TypeA)
	}
	if resp.Answers[0].Data != "192.168.1.1" {
		t.Errorf("answer data = %q, want 192.168.1.1", resp.Answers[0].Data)
	}
}





func TestParseDNSMessage_TooShort(t *testing.T) {
	_, err := parseDNSMessage([]byte{0x00, 0x01}) // too short for header
	if err == nil {
		t.Error("expected error for short message")
	}
}

func TestPtrToString(t *testing.T) {
	tests := []struct {
		labels []string
		want   string
	}{
		{[]string{"_workstation", "_tcp", "local"}, "_workstation._tcp.local."},
		{[]string{"slw-nas", "local"}, "slw-nas.local."},
		{[]string{"local"}, "local."},
	}
	for _, tt := range tests {
		got := ptrToString(tt.labels)
		if got != tt.want {
			t.Errorf("ptrToString(%v) = %q, want %q", tt.labels, got, tt.want)
		}
	}
}
