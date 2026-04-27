package mdns

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	mdnsIPv4   = "224.0.0.251"
	mdnsPort   = 5353
	bufferSize = 4096
)

// DNS header structure (12 bytes)
type dnsHeader struct {
	ID      uint16
	Flags   uint16
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

// DNS question
type dnsQuestion struct {
	Name    []string
	Type    uint16
	Class   uint16
	Unicast bool
}

// DNS resource record header
type dnsRRHeader struct {
	Name     []string
	Type     uint16
	Class    uint16
	TTL      uint32
	RDLength uint16
}

// Standard DNS types
const (
	TypeA     uint16 = 1
	TypePTR   uint16 = 12
	TypeHINFO uint16 = 13
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeSRV   uint16 = 33
	TypeANY   uint16 = 255
)

// DNS classes
const (
	ClassIN  uint16 = 1
	ClassANY uint16 = 255
)

// DNS flags
const (
	FlagResponse = 0x8000
)

// encodeDNSName encodes a domain name into DNS wire format.
func encodeDNSName(labels []string) []byte {
	var buf bytes.Buffer
	if len(labels) == 0 {
		buf.WriteByte(0) // root label
		return buf.Bytes()
	}
	for _, label := range labels {
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0)
	return buf.Bytes()
}

// parseDNSName parses a DNS name from wire format.
func parseDNSName(data []byte) (labels []string, consumed int, err error) {
	pos := 0
	started := false
	var parts []string

	for pos < len(data) {
		length := int(data[pos])
		if length == 0 {
			if !started {
				started = true
			}
			pos++
			break
		}
		if length&0xC0 == 0xC0 {
			if pos+1 >= len(data) {
				return nil, 0, fmt.Errorf("truncated DNS name pointer")
			}
			offset := int(uint16(length&0x3F)<<8 | uint16(data[pos+1]))
			rest, _, err := parseDNSName(data[offset:])
			if err != nil {
				return nil, 0, err
			}
			if started {
				parts = append(parts, rest...)
			} else {
				parts = rest
				started = true
			}
			pos += 2
			continue
		}
		if pos+1+int(length) > len(data) {
			return nil, 0, fmt.Errorf("truncated DNS name label")
		}
		label := string(data[pos+1 : pos+1+int(length)])
		parts = append(parts, label)
		pos += 1 + int(length)
		started = true
	}

	return parts, pos, nil
}

// parseQuestion parses a DNS question from wire format.
func parseQuestion(data []byte, offset int) (q dnsQuestion, n int, err error) {
	labels, consumed, err := parseDNSName(data[offset:])
	if err != nil {
		return q, 0, err
	}
	q.Name = labels
	off := offset + consumed
	if off+4 > len(data) {
		return q, 0, fmt.Errorf("question data too short")
	}
	q.Type = binary.BigEndian.Uint16(data[off:])
	q.Class = binary.BigEndian.Uint16(data[off+2:])
	if q.Class&0x8000 != 0 {
		q.Unicast = true
		q.Class &^= 0x8000
	}
	return q, consumed + 4, nil
}

// parseRRHeader parses a DNS resource record header.
func parseRRHeader(data []byte, offset int) (rr dnsRRHeader, n int, err error) {
	labels, consumed, err := parseDNSName(data[offset:])
	if err != nil {
		return rr, 0, err
	}
	rr.Name = labels
	off := offset + consumed
	if off+10 > len(data) {
		return rr, 0, fmt.Errorf("RR data too short")
	}
	rr.Type = binary.BigEndian.Uint16(data[off:])
	rr.Class = binary.BigEndian.Uint16(data[off+2:])
	rr.TTL = binary.BigEndian.Uint32(data[off+4:])
	rr.RDLength = binary.BigEndian.Uint16(data[off+8:])
	return rr, consumed + 10, nil
}

func parseA(data []byte, offset int, rdLength uint16) (string, error) {
	if rdLength != 4 || offset+4 > len(data) {
		return "", fmt.Errorf("invalid A record")
	}
	return net.IP(data[offset : offset+4]).String(), nil
}

func parseAAAA(data []byte, offset int, rdLength uint16) (string, error) {
	if rdLength != 16 || offset+16 > len(data) {
		return "", fmt.Errorf("invalid AAAA record")
	}
	return net.IP(data[offset : offset+16]).String(), nil
}

func parsePTR(data []byte, offset int, rdLength uint16) ([]string, error) {
	if offset+int(rdLength) > len(data) {
		return nil, fmt.Errorf("PTR data too short")
	}
	labels, _, err := parseDNSName(data[offset:])
	if err != nil {
		return nil, err
	}
	return labels, nil
}

func parseSRV(data []byte, offset int, rdLength uint16) ([]string, uint16, error) {
	if offset+6 > len(data) {
		return nil, 0, fmt.Errorf("SRV data too short")
	}
	_ = binary.BigEndian.Uint16(data[offset:])   // priority
	_ = binary.BigEndian.Uint16(data[offset+2:]) // weight
	port := binary.BigEndian.Uint16(data[offset+4:])
	target, _, err := parseDNSName(data[offset+6:])
	if err != nil {
		return nil, 0, err
	}
	return target, port, nil
}

func parseTXT(data []byte, offset int, rdLength uint16) ([]string, error) {
	end := offset + int(rdLength)
	var strings []string
	pos := offset
	for pos < end {
		length := int(data[pos])
		pos++
		if pos+length > end {
			break
		}
		if length > 0 {
			strings = append(strings, string(data[pos:pos+length]))
		}
		pos += length
	}
	return strings, nil
}

func ptrToString(labels []string) string {
	return strings.Join(labels, ".") + "."
}

// Client is an mDNS client.
type Client struct {
	conn *net.UDPConn
	addr *net.UDPAddr
}

// NewClient creates a new mDNS client.
func NewClient(iface *net.Interface) (*Client, error) {
	conn, err := net.ListenMulticastUDP("udp4", iface, &net.UDPAddr{
		IP:   net.ParseIP(mdnsIPv4),
		Port: mdnsPort,
	})
	if err != nil {
		return nil, fmt.Errorf("listen multicast udp: %w", err)
	}
	return &Client{
		conn: conn,
		addr: &net.UDPAddr{IP: net.ParseIP(mdnsIPv4), Port: mdnsPort},
	}, nil
}

// Close closes the client connection.
func (c *Client) Close() error {
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// SendQuery sends an mDNS query to the given target IP and returns the parsed response.
func (c *Client) SendQuery(ctx context.Context, targetIP string, questions []dnsQuestion) (*DNSResponse, error) {
	addr := &net.UDPAddr{IP: net.ParseIP(targetIP), Port: mdnsPort}
	if addr.IP == nil {
		return nil, fmt.Errorf("invalid target IP: %s", targetIP)
	}

	var buf bytes.Buffer
	hdr := dnsHeader{ID: 0, Flags: 0, QDCount: uint16(len(questions))}
	binary.Write(&buf, binary.BigEndian, hdr)
	for _, q := range questions {
		buf.Write(encodeDNSName(q.Name))
		b := make([]byte, 4)
		binary.BigEndian.PutUint16(b[0:2], q.Type)
		cl := q.Class
		if q.Unicast {
			cl |= 0x8000
		}
		binary.BigEndian.PutUint16(b[2:4], cl)
		buf.Write(b)
	}

	_, err := c.conn.WriteToUDP(buf.Bytes(), addr)
	if err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	c.conn.SetReadDeadline(deadline)

	respBuf := make([]byte, bufferSize)
	var resp DNSResponse
	for {
		n, _, err := c.conn.ReadFromUDP(respBuf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				break
			}
			if err == io.EOF {
				break
			}
			return nil, fmt.Errorf("read: %w", err)
		}
		rxResp, err := parseDNSMessage(respBuf[:n])
		if err != nil {
			continue
		}
		if rxResp.IsResponse {
			resp = *rxResp
			break
		}
	}

	return &resp, nil
}

// DNSResponse holds parsed DNS response data.
type DNSResponse struct {
	IsResponse bool
	Answers    []DNSRecord
}

// DNSRecord represents a parsed DNS resource record.
type DNSRecord struct {
	Name    []string
	Type    uint16
	Class   uint16
	TTL     uint32
	Data    string
	RawData []string
}

// parseDNSMessage parses a raw DNS message.
func parseDNSMessage(data []byte) (*DNSResponse, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("message too short")
	}
	hdr := dnsHeader{
		ID:      binary.BigEndian.Uint16(data[0:]),
		Flags:   binary.BigEndian.Uint16(data[2:]),
		QDCount: binary.BigEndian.Uint16(data[4:]),
		ANCount: binary.BigEndian.Uint16(data[6:]),
		NSCount: binary.BigEndian.Uint16(data[8:]),
		ARCount: binary.BigEndian.Uint16(data[10:]),
	}
	resp := &DNSResponse{IsResponse: hdr.Flags&FlagResponse != 0}
	offset := 12
	for i := uint16(0); i < hdr.QDCount; i++ {
		_, n, err := parseQuestion(data, offset)
		if err != nil {
			break
		}
		offset += n
	}
	totalRR := hdr.ANCount + hdr.NSCount + hdr.ARCount
	for i := uint16(0); i < totalRR; i++ {
		rr, n, err := parseRRHeader(data, offset)
		if err != nil {
			break
		}
		offset += n
		if offset+int(rr.RDLength) > len(data) {
			break
		}
		rec := DNSRecord{Name: rr.Name, Type: rr.Type, Class: rr.Class, TTL: rr.TTL}
		rec.Data = strings.Join(rr.Name, ".") + "."
		switch rr.Type {
		case TypeA:
			if ip, err := parseA(data, offset, rr.RDLength); err == nil {
				rec.Data = ip
			}
		case TypeAAAA:
			if ip, err := parseAAAA(data, offset, rr.RDLength); err == nil {
				rec.Data = ip
			}
		case TypePTR:
			if labels, err := parsePTR(data, offset, rr.RDLength); err == nil {
				rec.Data = ptrToString(labels)
			}
		case TypeSRV:
			target, port, _ := parseSRV(data, offset, rr.RDLength)
			rec.Data = fmt.Sprintf("%s:%d", ptrToString(target), port)
		case TypeTXT:
			if txt, err := parseTXT(data, offset, rr.RDLength); err == nil {
				rec.RawData = txt
				rec.Data = strings.Join(txt, " ")
			}
		}
		resp.Answers = append(resp.Answers, rec)
		offset += int(rr.RDLength)
	}
	return resp, nil
}

// QueryOne sends a single mDNS query for the given name and type.
func (c *Client) QueryOne(ctx context.Context, targetIP string, name string, qtype uint16) (*DNSResponse, error) {
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	q := dnsQuestion{Name: labels, Type: qtype, Class: ClassIN, Unicast: true}
	return c.SendQuery(ctx, targetIP, []dnsQuestion{q})
}
