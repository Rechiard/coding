//go:build ignore

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Minimal copy of the parsing code to trace through
func parseDNSName(data []byte) ([]string, int, error) {
	pos := 0
	var parts []string
	for pos < len(data) {
		length := int(data[pos])
		if length == 0 {
			pos++
			break
		}
		if length&0xC0 == 0xC0 {
			if pos+1 >= len(data) {
				return nil, 0, fmt.Errorf("truncated")
			}
			pos += 2
			continue
		}
		end := pos + 1 + length
		if end > len(data) {
			return nil, 0, fmt.Errorf("truncated")
		}
		parts = append(parts, string(data[pos+1:end]))
		pos = end
	}
	return parts, pos, nil
}

func parseQuestion(data []byte, offset int) ([]string, int, error) {
	labels, consumed, err := parseDNSName(data[offset:])
	if err != nil {
		return nil, 0, err
	}
	consumed += 4 // QTYPE(2) + QCLASS(2)
	if offset+consumed > len(data) {
		return nil, 0, fmt.Errorf("truncated")
	}
	return labels, consumed, nil
}

func parseRRHeader(data []byte, offset int) (name []string, consumed int, rdLength uint16, err error) {
	name, consumed, err = parseDNSName(data[offset:])
	if err != nil {
		return
	}
	consumed += 10 // Type(2) + Class(2) + TTL(4) + RDLength(2)
	if offset+consumed > len(data) {
		err = fmt.Errorf("truncated header at offset %d", offset)
		return
	}
	off := offset + consumed - 10
	rdLength = binary.BigEndian.Uint16(data[off+8:])
	return
}

func parsePTR(data []byte, offset int, rdLength uint16) ([]string, error) {
	if offset+int(rdLength) > len(data) {
		return nil, fmt.Errorf("truncated")
	}
	labels, _, err := parseDNSName(data[offset:])
	return labels, err
}

func ptrToString(labels []string) string {
	if len(labels) == 0 {
		return "."
	}
	result := ""
	for i, l := range labels {
		if i > 0 {
			result += "."
		}
		result += l
	}
	return result + "."
}

func main() {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 0x00, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00})
	buf.WriteString("\x0c_workstation\x05_tcp\x05local\x00")
	buf.Write([]byte{0x00, 0x0c})
	buf.Write([]byte{0x00, 0x01})
	buf.Write([]byte{0x00, 0x00, 0x00, 0x0a})
	buf.Write([]byte{0x00, 0x14})
	buf.WriteString("\x07slw-nas\x05_tcp\x05local\x00")

	data := buf.Bytes()
	fmt.Printf("Total len: %d\n", len(data))

	hdrID := binary.BigEndian.Uint16(data[0:])
	hdrFlags := binary.BigEndian.Uint16(data[2:])
	hdrQD := binary.BigEndian.Uint16(data[4:])
	hdrAN := binary.BigEndian.Uint16(data[6:])
	hdrNS := binary.BigEndian.Uint16(data[8:])
	hdrAR := binary.BigEndian.Uint16(data[10:])
	fmt.Printf("Header: ID=%d Flags=%#x QDCount=%d ANCount=%d NSCount=%d ARCount=%d\n",
		hdrID, hdrFlags, hdrQD, hdrAN, hdrNS, hdrAR)

	offset := 12
	totalRR := hdrAN + hdrNS + hdrAR
	fmt.Printf("totalRR = %d\n", totalRR)

	for i := uint16(0); i < totalRR; i++ {
		fmt.Printf("\nRR %d: starting at offset %d\n", i, offset)
		name, consumed, rdLength, err := parseRRHeader(data, offset)
		if err != nil {
			fmt.Printf("  ERROR: %v\n", err)
			break
		}
		fmt.Printf("  name=%v consumed=%d rdLength=%d\n", name, consumed, rdLength)
		offset += consumed
		fmt.Printf("  offset after header: %d (boundary check: %d > %d = %v)\n",
			offset, offset+int(rdLength), len(data), offset+int(rdLength) > len(data))
		if offset+int(rdLength) > len(data) {
			fmt.Printf("  BREAK: data too short\n")
			break
		}
		recName := name
		if len(name) == 0 {
			labels, _, _ := parseDNSName(data[offset:])
			recName = labels
		}
		if len(recName) > 0 && recName[len(recName)-1] == "workstation" {
			labels, _ := parsePTR(data, offset, rdLength)
			recName = labels
		}
		fmt.Printf("  rec.Data (name) = %s\n", ptrToString(recName))
		offset += int(rdLength)
		fmt.Printf("  offset after data: %d\n", offset)
	}
}
