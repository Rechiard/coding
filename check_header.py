with open(r'E:\vibeCoding\mdns\client_test.go', 'rb') as f:
    content = f.read()

idx = content.find(b'buf.Write([]byte{0x00, 0x00, 0x81, 0x80')
snippet = content[idx:idx+80]
print('First 80 bytes from header Write:')
print(snippet[:80].hex())
print()

# The Go source: buf.Write([]byte{0x00, 0x00, 0x81, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00})
# After replace: 0x00, 0x00, 0x81, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00
# The data bytes start after 'buf.Write([]byte{'
# Let's find the first 0x00 0x00 0x81 in the raw bytes
data_idx = snippet.find(b'\x00\x00\x81')
print(f'Data bytes start at offset {data_idx} in snippet')
for i in range(12):
    print(f'  [{i}] = 0x{snippet[data_idx+i]:02x}')
