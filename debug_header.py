import re

with open(r'E:\vibeCoding\mdns\client_test.go', 'rb') as f:
    content = f.read()

# Find the header pattern
pattern = rb'buf\.Write.*0x00.*0x00.*0x81.*0x80'
matches = [m.start() for m in re.finditer(pattern, content)]
for m in matches[:3]:
    end = min(m+100, len(content))
    print(f'At byte {m}:')
    print(f'  hex: {content[m:m+30].hex()}')
    snippet = content[m:end]
    # Find the newline after this Write
    nl = snippet.find(b'\n')
    if nl > 0:
        print(f'  source: {snippet[:nl].decode("utf-8", errors="replace")}')
    print()
