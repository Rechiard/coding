import re

with open(r'E:\vibeCoding\mdns\client_test.go', 'r', encoding='utf-8-sig') as f:
    content = f.read()

# Find the header Write statements
matches = list(re.finditer(r'buf\.Write\(\[\]byte\{([^}]+)\}\)', content))
for m in matches:
    body = m.group(1)
    if '0x81' in body:
        print(f'At char {m.start()}:')
        print(f'  {m.group(0)[:80]}')
        # Parse the bytes
        bytes_list = [b.strip() for b in body.split(',')]
        parsed = []
        for b in bytes_list:
            if b.startswith('0x'):
                parsed.append(int(b, 16))
            elif b.startswith('0'):
                parsed.append(int(b, 8))
            elif b.isdigit():
                parsed.append(int(b))
        if len(parsed) >= 12:
            print(f'  QDCount[4:6]={parsed[4]<<8|parsed[5]} ANCount[6:8]={parsed[6]<<8|parsed[7]} NSCount[8:10]={parsed[8]<<8|parsed[9]} ARCount[10:12]={parsed[10]<<8|parsed[11]}')
        print()
