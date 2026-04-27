// +build ignore

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

func main() {
	// Simulate the exact test data
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 0x00, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00})
	buf.WriteString("\x0c_workstation\x05_tcp\x05local\x00")
	buf.Write([]byte{0x00, 0x0c})             // Type = PTR
	buf.Write([]byte{0x00, 0x01})             // Class = IN
	buf.Write([]byte{0x00, 0x00, 0x00, 0x0a}) // TTL = 10
	buf.Write([]byte{0x00, 0x14})             // RDLength = 20
	buf.WriteString("\x07slw-nas\x05_tcp\x05local\x00")

	data := buf.Bytes()
	fmt.Printf("Total len: %d\n", len(data))
	fmt.Printf("Header: % x\n", data[0:12])
	fmt.Printf("  QDCount at [4:6]:  %d\n", binary.BigEndian.Uint16(data[4:6]))
	fmt.Printf("  ANCount at [6:8]:  %d\n", binary.BigEndian.Uint16(data[6:8]))

	// Show bytes around key positions
	for i := 10; i < min(65, len(data)); i++ {
		fmt.Printf("  [%2d]: 0x%02x ('%c')\n", i, data[i], data[i])
	}

	// Trace parseQuestion at offset 12
	fmt.Println("\n--- parseQuestion at offset 12 ---")
	pos := 12
	for pos < len(data) {
		length := int(data[pos])
		if length == 0 {
			fmt.Printf("  pos=%d: null terminator\n", pos)
			pos++
			break
		}
		end := pos + 1 + length
		fmt.Printf("  pos=%d: len=%d label='%s'\n", pos, length, string(data[pos+1:end]))
		pos = end
	}
	fmt.Printf("  consumed = %d, next offset = %d\n", pos-12, pos)
}
