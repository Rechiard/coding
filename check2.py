with open(r'E:\vibeCoding\mdns\client_test.go', 'r', encoding='utf-8-sig') as f:
    content = f.read()

old = '0x00, 0x00, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01'
new = '0x00, 0x00, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01'

if old in content:
    print('OLD header still present!')
else:
    print('Old header not found')

if new in content:
    print('Correct header found!')
else:
    print('Correct header NOT found')

# Also check the full 12-byte header
full_old = '0x00, 0x00, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00'
full_new = '0x00, 0x00, 0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00'
if full_old in content:
    print('Full OLD header present:', content.count(full_old), 'times')
if full_new in content:
    print('Full NEW header present:', content.count(full_new), 'times')

# Parse ANCount from the header
import re
for m in re.finditer(r'buf\.Write\(\[\]byte\{([^}]+)\}\)', content):
    body = m.group(1)
    if '0x81' in body:
        parts = [p.strip() for p in body.split(',')]
        bytes_val = []
        for p in parts[:12]:
            if p.startswith('0x'):
                bytes_val.append(int(p, 16))
            elif p.isdigit():
                bytes_val.append(int(p))
        if len(bytes_val) >= 12:
            an = bytes_val[6] << 8 | bytes_val[7]
            print(f'  ANCount={an} (bytes {bytes_val[6]:02x},{bytes_val[7]:02x})')
